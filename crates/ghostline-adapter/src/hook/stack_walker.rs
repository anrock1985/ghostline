//! Полноценный stack walker для x86.
//!
//! Поддерживает:
//! - EBP-based frame walking (standard frame pointers)
//! - ESP-based stack scanning (fallback)
//! - Frame validation (bounds, alignment, return address sanity)
//! - Function boundary detection via prologue scanning
//! - Module enrichment (which module each frame belongs to)

use crate::hook::engine::ENGINE_IMAGE_SIZE;
use crate::hook::runtime::ENGINE_BASE;
use std::sync::atomic::Ordering;

/// Результат разбора кадра стека.
#[derive(Debug, Clone, Copy)]
pub struct StackFrame {
    /// Адрес возврата (instruction after call)
    pub ret_addr: u32,
    /// RVA относительно базы Engine.dll (если внутри)
    pub rva: u32,
    /// База кадра (EBP значение)
    pub frame_base: u32,
    /// Указатель стека на входе в кадр (ESP)
    pub stack_ptr: u32,
    /// Глубина от текущего кадра
    pub depth: u32,
    /// Внутри Engine.dll?
    pub in_engine: bool,
}

/// Конфигурация stack walker.
#[derive(Debug, Clone)]
pub struct StackWalkConfig {
    pub max_depth: u32,
    pub validate_frames: bool,
    pub scan_for_prologue: bool,
    pub engine_base: u32,
    pub engine_end: u32,
}

impl Default for StackWalkConfig {
    fn default() -> Self {
        let base = ENGINE_BASE.load(Ordering::SeqCst);
        Self {
            max_depth: 64,
            validate_frames: true,
            scan_for_prologue: true,
            engine_base: base,
            engine_end: base + ENGINE_IMAGE_SIZE,
        }
    }
}

/// Результат полного stack walk.
#[derive(Debug, Clone)]
pub struct StackTrace {
    pub frames: Vec<StackFrame>,
    pub tid: u32,
    pub timestamp_ms: u64,
    pub initial_esp: u32,
    pub initial_ebp: u32,
}

impl StackTrace {
    pub fn new(tid: u32, esp: u32, ebp: u32) -> Self {
        Self {
            frames: Vec::new(),
            tid,
            timestamp_ms: crate::hook::debug_logger::now_ms(),
            initial_esp: esp,
            initial_ebp: ebp,
        }
    }

    pub fn add_frame(&mut self, frame: StackFrame) {
        self.frames.push(frame);
    }

    /// Форматирует трассировку для лога.
    pub fn format(&self, _engine_base: u32) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "StackTrace tid={} esp=0x{:08x} ebp=0x{:08x} frames={}:\n",
            self.tid,
            self.initial_esp,
            self.initial_ebp,
            self.frames.len()
        ));
        for (i, f) in self.frames.iter().enumerate() {
            let module = if f.in_engine { "Engine.dll" } else { "other" };
            out.push_str(&format!(
                "  #{:2} ret=0x{:08x} rva=0x{:06x} ebp=0x{:08x} esp=0x{:08x} [{}]\n",
                i, f.ret_addr, f.rva, f.frame_base, f.stack_ptr, module
            ));
        }
        out
    }
}

/// Stack walker с EBP-based frame walking.
pub struct StackWalker {
    config: StackWalkConfig,
}

impl StackWalker {
    pub fn new(config: StackWalkConfig) -> Self {
        Self { config }
    }

    /// Основной метод: unwind стека от заданных ESP/EBP.
    /// `esp` — указатель стека в момент вызова (до prologue функции).
    /// `ebp` — текущий EBP (может быть 0 если frame pointer omitted).
    pub fn walk(&self, esp: u32, ebp: u32) -> StackTrace {
        let tid = unsafe { crate::hook::runtime::GetCurrentThreadId() };
        let mut trace = StackTrace::new(tid, esp, ebp);
        let mut depth = 0u32;

        // Сначала пробуем EBP-based walk если EBP валиден
        if ebp != 0 && self.is_valid_frame_ptr(ebp) {
            self.walk_ebp_chain(ebp, &mut trace, &mut depth);
        } else {
            // Fallback: ESP-based stack scanning
            self.walk_esp_stack(esp, &mut trace, &mut depth);
        }

        trace
    }

    /// EBP-based frame walking: следует по цепочке saved EBP.
    fn walk_ebp_chain(&self, initial_ebp: u32, trace: &mut StackTrace, depth: &mut u32) {
        let mut current_ebp = initial_ebp as *const u32;

        for _ in 0..self.config.max_depth {
            let ebp_val = current_ebp as u32;
            if !self.is_valid_frame_ptr(ebp_val) {
                break;
            }

            // Return address at [ebp+4]
            let ret_addr = unsafe { *current_ebp.add(1) };
            if ret_addr == 0 {
                break;
            }

            let rva = ret_addr.wrapping_sub(self.config.engine_base);
            let in_engine =
                ret_addr >= self.config.engine_base && ret_addr < self.config.engine_end;

            trace.add_frame(StackFrame {
                ret_addr,
                rva,
                frame_base: ebp_val,
                stack_ptr: ebp_val + 8, // approximate ESP after prologue
                depth: *depth,
                in_engine,
            });
            *depth += 1;

            // Next frame: saved EBP at [ebp]
            let next_ebp = unsafe { *current_ebp as *const u32 };
            if next_ebp as u32 <= ebp_val {
                break;
            } // EBP must grow upward
            current_ebp = next_ebp;
        }
    }

    /// ESP-based stack scanning: сканирует стек вверх от ESP.
    fn walk_esp_stack(&self, initial_esp: u32, trace: &mut StackTrace, depth: &mut u32) {
        let mut esp = initial_esp;
        let stack_top = 0x7FFF_F000u32; // conservative stack top

        for _ in 0..self.config.max_depth * 4 {
            if esp >= stack_top {
                break;
            }
            let addr = esp as *const u32;
            let val = unsafe { *addr };
            esp = esp.wrapping_add(4);

            if val == 0 {
                continue;
            }
            if val < 0x10000 {
                continue;
            } // below user space
            if val >= 0x8000_0000 {
                continue;
            } // kernel space

            let rva = val.wrapping_sub(self.config.engine_base);
            let in_engine = val >= self.config.engine_base && val < self.config.engine_end;

            // Heuristic: looks like return address?
            if in_engine || (val & 0xFFF) != 0 {
                // not page-aligned (likely code)
                trace.add_frame(StackFrame {
                    ret_addr: val,
                    rva,
                    frame_base: 0,
                    stack_ptr: esp.wrapping_sub(4),
                    depth: *depth,
                    in_engine,
                });
                *depth += 1;
            }
        }
    }

    /// Проверяет, что указатель похож на валидный frame pointer.
    fn is_valid_frame_ptr(&self, ebp: u32) -> bool {
        if !self.config.validate_frames {
            return true;
        }
        // Stack range check
        if !(0x10000..=0x7FFF_F000).contains(&ebp) {
            return false;
        }
        // 4-byte aligned
        if ebp & 3 != 0 {
            return false;
        }
        // Readable memory (basic check)
        true // TODO: VirtualQuery check
    }

    /// Попытка найти границу функции (prologue) вниз от адреса.
    pub fn find_function_start(&self, addr: u32) -> Option<u32> {
        if !self.config.scan_for_prologue {
            return None;
        }
        let mut scan = addr;
        let min_addr = self.config.engine_base.max(addr.saturating_sub(256));
        for _ in 0..256 {
            if scan <= min_addr {
                break;
            }
            if self.looks_like_prologue(scan) {
                return Some(scan);
            }
            scan = scan.wrapping_sub(1);
        }
        None
    }

    /// Проверяет, похож ли байт на стандартный пролог MSVC.
    fn looks_like_prologue(&self, addr: u32) -> bool {
        // Standard MSVC prolog: 55 8B EC 6A FF 68 XX XX XX XX
        let bytes = unsafe { std::slice::from_raw_parts(addr as *const u8, 10) };
        bytes.len() >= 6 &&
        bytes[0] == 0x55 &&     // push ebp
        bytes[1] == 0x8B &&     // mov ebp, esp
        bytes[2] == 0xEC &&
        bytes[3] == 0x6A &&     // push -1
        bytes[4] == 0xFF &&
        bytes[5] == 0x68 // push imm32 (SEH handler)
    }

    /// Дамп стека вокруг ESP для диагностики.
    pub fn dump_stack_region(&self, esp: u32, size: usize) -> Vec<u8> {
        let size = size.min(512);
        let start = esp.saturating_sub(64);
        let mut buf = vec![0u8; size];
        unsafe {
            std::ptr::copy_nonoverlapping(start as *const u8, buf.as_mut_ptr(), size);
        }
        buf
    }
}

/// Удобная функция для захвата трассировки из текущего контекста.
pub fn capture_stack_trace() -> StackTrace {
    let config = StackWalkConfig::default();
    let walker = StackWalker::new(config);
    let mut esp: u32;
    let mut ebp: u32;
    unsafe {
        core::arch::asm!("mov {}, esp", out(reg) esp);
        core::arch::asm!("mov {}, ebp", out(reg) ebp);
    }
    walker.walk(esp, ebp)
}

/// Дамп контекста регистров для диагностики.
pub fn dump_registers() -> String {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    let (esi, edi, esp, ebp): (u32, u32, u32, u32);
    unsafe {
        core::arch::asm!(
            "mov {0}, eax",
            "mov {1}, ebx",
            "mov {2}, ecx",
            "mov {3}, edx",
            lateout(reg) eax,
            lateout(reg) ebx,
            lateout(reg) ecx,
            lateout(reg) edx,
        );
        core::arch::asm!(
            "mov {0}, esi",
            "mov {1}, edi",
            "mov {2}, esp",
            "mov {3}, ebp",
            lateout(reg) esi,
            lateout(reg) edi,
            lateout(reg) esp,
            lateout(reg) ebp,
        );
    }
    let eip = 0u32;
    format!(
        "eax=0x{:08x} ebx=0x{:08x} ecx=0x{:08x} edx=0x{:08x} esi=0x{:08x} edi=0x{:08x} esp=0x{:08x} ebp=0x{:08x} eip=0x{:08x}",
        eax, ebx, ecx, edx, esi, edi, esp, ebp, eip
    )
}
