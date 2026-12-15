//! Реализация inline-перехвата через трамплин (только `windows`).

use super::{PROLOGUE_LEN, encode_jmp_rel32, prologue_matches};
use crate::diag;
use std::ffi::c_void;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const TRAMPOLINE_SIZE: usize = PROLOGUE_LEN + 5;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(addr: *mut c_void, size: usize, alloc_type: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(addr: *mut c_void, size: usize, free_type: u32) -> i32;
    fn VirtualProtect(addr: *mut c_void, size: usize, new: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(process: isize, addr: *const c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> isize;
}

/// Ошибка установки перехвата. Все варианты — безопасный отказ: хук не встал,
/// код игры остался нетронутым.
#[derive(Debug, PartialEq, Eq)]
pub enum HookError {
    /// По адресу цели нет стандартного пролога MSVC — хук не поставлен.
    UnexpectedPrologue,
    /// Не удалось выделить исполняемую память под трамплин.
    TrampolineAlloc,
    /// Не удалось изменить защиту страницы цели.
    ProtectFailed,
}

/// Установленный перехват: оригинальный пролог перенесён в трамплин, на входе
/// функции стоит `jmp` на детур.
pub struct InlineHook {
    target: *mut u8,
    detour: *mut u8,
    effective_detour: *mut u8, // реальный адрес прыжка (near stub или оригинальный detour)
    trampoline: *mut u8,
    original: [u8; PROLOGUE_LEN],
    active: bool,
}

impl InlineHook {
    /// Адрес цели хука (куда был записан jmp).
    pub fn target(&self) -> *mut u8 {
        self.target
    }

    /// Адрес оригинального детура.
    pub fn detour(&self) -> *mut u8 {
        self.detour
    }

    /// Эффективный адрес прыжка (near stub или detour).
    pub fn effective_detour(&self) -> *mut u8 {
        self.effective_detour
    }
}

// Указатели живут в адресном пространстве процесса-клиента на протяжении
// времени жизни хука; доступ к полям — read-only после установки.
unsafe impl Send for InlineHook {}
unsafe impl Sync for InlineHook {}

/// Подготовленный, но ещё не записанный inline-хук.
///
/// Содержит всё, что требует аллокации и логирования: прочитанный пролог,
/// трамплин и near stub. [`InlineHook::commit`] только фиксирует байты.
pub struct PreparedInline {
    target: *mut u8,
    detour: *mut u8,
    effective_detour: *mut u8,
    trampoline: *mut u8,
    original: [u8; PROLOGUE_LEN],
}

unsafe impl Send for PreparedInline {}

impl InlineHook {
    /// Проверяет, помещается ли относительный прыжок в 32 бита со знаком.
    /// Используем консервативный порог 512 МБ вместо полных 2 ГБ для надежности
    /// cross-module хуков (rel32 кодируется со знаком, граничные случаи могут
    /// давать некорректный код прыжка).
    fn rel32_fits(from: usize, to: usize) -> bool {
        const MAX_REL32_DISTANCE: usize = 512 * 1024 * 1024; // 512 МБ
        let diff = to.max(from) - to.min(from);
        diff <= MAX_REL32_DISTANCE
    }

    /// Выделяет "near stub" рядом с target для дальнего прыжка к detour.
    /// Stub делает: push ecx; mov eax, detour_addr; pop ecx; jmp eax  (9 байт: 51 B8 xx xx xx xx 59 FF E0)
    /// Это сохраняет ECX (this для thiscall) и стек для перехода к детуру.
    ///
    /// ВАЖНО: VirtualAlloc с конкретным адресом может вернуть другой адрес.
    /// Мы проверяем, что возвращённый адрес находится в пределах ±1GB от target,
    /// иначе освобождаем и пробуем следующий адрес.
    /// x86 rel32 jump поддерживает ±2GB, поэтому используем ±1GB запас.
    unsafe fn alloc_near_stub(target: usize, detour: usize) -> Result<*mut u8, HookError> {
        unsafe {
            let start = target.saturating_sub(1024 * 1024 * 1024);
            let end = target.saturating_add(1024 * 1024 * 1024);

            let mut addr = start & !0xFFF; // выравнивание на страницу
            while addr < end {
                let stub = VirtualAlloc(
                    addr as *mut c_void,
                    0x1000,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                ) as *mut u8;

                if !stub.is_null() {
                    let stub_addr = stub as usize;

                    // КРИТИЧНО: VirtualAlloc может вернуть адрес далеко от запрошенного.
                    // Проверяем, что stub находится в пределах ±1GB от target.
                    let distance = stub_addr.abs_diff(target);

                    if distance > 1024 * 1024 * 1024 {
                        // Слишком далеко - освобождаем и пробуем следующий адрес
                        diag::log_line(&format!(
                            "InlineHook: near stub at 0x{:08x} too far from target 0x{:08x} (distance={}MB), skipping",
                            stub_addr,
                            target,
                            distance / (1024 * 1024)
                        ));
                        VirtualFree(stub as *mut c_void, 0, MEM_RELEASE);
                        addr += 0x1000;
                        continue;
                    }

                    // Пишем: push ecx (51); mov eax, detour_addr (B8 xx xx xx xx); pop ecx (59); jmp eax (FF E0)
                    // 9 байт: 51 B8 xx xx xx xx 59 FF E0
                    // Это сохраняет ECX (this для thiscall) через стек.
                    let mut code = [0x90_u8; 9];
                    code[0] = 0x51; // push ecx
                    code[1] = 0xB8; // mov eax, imm32
                    code[2..6].copy_from_slice(&(detour as u32).to_le_bytes());
                    code[6] = 0x59; // pop ecx
                    code[7] = 0xFF; // jmp eax
                    code[8] = 0xE0;
                    std::ptr::copy_nonoverlapping(code.as_ptr(), stub, 9);

                    // Flush instruction cache for the stub page
                    FlushInstructionCache(GetCurrentProcess(), stub as *const c_void, 9);

                    // Verify stub content
                    let mut verify = [0_u8; 9];
                    std::ptr::copy_nonoverlapping(stub, verify.as_mut_ptr(), 9);
                    diag::log_line(&format!(
                        "InlineHook: near stub at 0x{:08x} content: {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} {:02x} (expected 51 B8 xx xx xx xx 59 FF E0)",
                        stub as usize,
                        verify[0],
                        verify[1],
                        verify[2],
                        verify[3],
                        verify[4],
                        verify[5],
                        verify[6],
                        verify[7],
                        verify[8]
                    ));

                    return Ok(stub);
                }
                addr += 0x1000;
            }
            Err(HookError::TrampolineAlloc)
        }
    }

    /// Ставит `jmp` с адреса `target` на `detour`, сохранив оригинальный пролог
    /// в трамплине. Требует, чтобы по `target` был стандартный пролог MSVC.
    ///
    /// # Safety
    ///
    /// `target` должен указывать на начало реальной функции в исполняемой
    /// памяти; `detour` — на корректный детур с тем же соглашением о вызове.
    pub unsafe fn install(target: usize, detour: usize) -> Result<Self, HookError> {
        // Подготовка аллоцирует память и пишет в лог, поэтому выполняется
        // **до** заморозки потоков (см. [`PreparedInline`]).
        let prepared = unsafe { Self::prepare(target, detour)? };
        // Фиксация пишет только байты и не блокируется; безопасна под заморозкой.
        unsafe { Self::commit(prepared) }
    }

    /// Готовит хук: читает пролог, при необходимости выделяет near stub и
    /// трамплин. **Ничего не пишет в код цели.**
    ///
    /// Отделена от [`commit`](Self::commit), потому что подготовка аллоцирует
    /// память и пишет в лог. Выполнять её при замороженных потоках нельзя:
    /// остановленный поток мог держать блокировку кучи, и тогда аллокация
    /// нашего потока зависнет навсегда (наблюдалось в прогоне `0.1.189`).
    ///
    /// # Safety
    ///
    /// `target` должен указывать на начало реальной функции в исполняемой
    /// памяти; `detour` — на корректный детур с тем же соглашением о вызове.
    pub unsafe fn prepare(target: usize, detour: usize) -> Result<PreparedInline, HookError> {
        let target_ptr = target as *mut u8;
        let mut original = [0_u8; PROLOGUE_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(target_ptr, original.as_mut_ptr(), PROLOGUE_LEN);
        }
        if !prologue_matches(&original) {
            return Err(HookError::UnexpectedPrologue);
        }

        // Если detour слишком далеко для rel32 — создаём near stub.
        let effective_detour = if Self::rel32_fits(target, detour) {
            detour
        } else {
            diag::log_line(&format!(
                "InlineHook: detour too far (target=0x{:08x}, detour=0x{:08x}), allocating near stub",
                target, detour
            ));
            let stub = unsafe { Self::alloc_near_stub(target, detour)? };
            diag::log_line(&format!(
                "InlineHook: near stub allocated at 0x{:08x} for target 0x{:08x}",
                stub as usize, target
            ));
            stub as usize
        };

        let trampoline = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                TRAMPOLINE_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            )
        } as *mut u8;
        if trampoline.is_null() {
            return Err(HookError::TrampolineAlloc);
        }

        // Трамплин: оригинальные байты пролога + `jmp target + PROLOGUE_LEN`.
        unsafe {
            std::ptr::copy_nonoverlapping(original.as_ptr(), trampoline, PROLOGUE_LEN);
            let back = encode_jmp_rel32(trampoline as usize + PROLOGUE_LEN, target + PROLOGUE_LEN);
            std::ptr::copy_nonoverlapping(back.as_ptr(), trampoline.add(PROLOGUE_LEN), 5);
        }

        Ok(PreparedInline {
            target: target_ptr,
            detour: detour as *mut u8,
            effective_detour: effective_detour as *mut u8,
            trampoline,
            original,
        })
    }

    /// Записывает подготовленный хук в код цели.
    ///
    /// Не аллоцирует память, не пишет в лог и не берёт блокировок — только
    /// `VirtualProtect`, одну запись блока и `FlushInstructionCache`. Поэтому
    /// вызов безопасен при замороженных потоках.
    ///
    /// # Safety
    ///
    /// `prepared` должен быть получен из [`prepare`](Self::prepare) для живой
    /// цели; повторная фиксация одного подготовленного хука запрещена.
    pub unsafe fn commit(prepared: PreparedInline) -> Result<Self, HookError> {
        let PreparedInline {
            target: target_ptr,
            detour,
            effective_detour,
            trampoline,
            original,
        } = prepared;

        let mut old_protect = 0_u32;
        let ok = unsafe {
            VirtualProtect(
                target_ptr as *mut c_void,
                PROLOGUE_LEN,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if ok == 0 {
            unsafe {
                VirtualFree(trampoline as *mut c_void, 0, MEM_RELEASE);
            }
            return Err(HookError::ProtectFailed);
        }

        unsafe {
            // Пролог переписывается **одним** `copy_nonoverlapping` всего блока
            // (jmp + NOP до конца): между отдельными записями не должно быть окна,
            // когда по адресу лежит недописанная последовательность. Даже при
            // замороженных потоках это убирает гонку, если заморозка не удалась.
            let mut patch = [0x90_u8; PROLOGUE_LEN];
            let jump = encode_jmp_rel32(target_ptr as usize, effective_detour as usize);
            patch[..jump.len()].copy_from_slice(&jump);
            std::ptr::copy_nonoverlapping(patch.as_ptr(), target_ptr, PROLOGUE_LEN);
            let mut restored = 0_u32;
            VirtualProtect(
                target_ptr as *mut c_void,
                PROLOGUE_LEN,
                old_protect,
                &mut restored,
            );
            FlushInstructionCache(
                GetCurrentProcess(),
                target_ptr as *const c_void,
                PROLOGUE_LEN,
            );
        }

        Ok(Self {
            target: target_ptr,
            detour,
            effective_detour,
            trampoline,
            original,
            active: true,
        })
    }

    /// Адрес трамплина — вызывающая сторона использует его как оригинал функции.
    pub fn trampoline(&self) -> *const c_void {
        self.trampoline as *const c_void
    }

    /// Перечитывает установленный патч и сообщает, стоит ли по адресу тела
    /// `jmp` на детур. `false` — патч не применился или был перезаписан
    /// (например, античитом): тогда хук нерабочий и должен быть снят.
    pub fn verify_patched(&self) -> bool {
        if !self.active {
            return false;
        }
        let mut current = [0_u8; PROLOGUE_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(self.target, current.as_mut_ptr(), PROLOGUE_LEN);
        }
        if current[0] != 0xE9 {
            return false;
        }
        let rel = i32::from_le_bytes([current[1], current[2], current[3], current[4]]);
        let dest = (self.target as usize as i64 + 5 + rel as i64) as usize;
        dest == self.effective_detour as usize
    }

    /// Снимает хук, восстанавливая оригинальный пролог.
    pub fn uninstall(&mut self) {
        if !self.active {
            return;
        }
        unsafe {
            let mut old_protect = 0_u32;
            if VirtualProtect(
                self.target as *mut c_void,
                PROLOGUE_LEN,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                std::ptr::copy_nonoverlapping(self.original.as_ptr(), self.target, PROLOGUE_LEN);
                let mut restored = 0_u32;
                VirtualProtect(
                    self.target as *mut c_void,
                    PROLOGUE_LEN,
                    old_protect,
                    &mut restored,
                );
                FlushInstructionCache(
                    GetCurrentProcess(),
                    self.target as *const c_void,
                    PROLOGUE_LEN,
                );
            }
            // Трамплин **не освобождаем**. Поток игры мог пройти патченный
            // пролог и уже находиться внутри детура; после возврата он вызовет
            // трамплин, и освобождение обернулось бы падением клиента или
            // исполнением чужой кучи. Адаптер одноразовый на процесс (DLL не
            // выгружается через `FreeLibrary`), поэтому утечка одной страницы
            // на хук — принятая плата за отсутствие гонки. Указатели трамплина
            // (`ORIG_SEND`/`ORIG_RECV`/`IAT_TRAMPS`) по той же причине остаются
            // заполненными: вошедший детур обязан довести вызов до оригинала.
        }
        self.active = false;
    }
}

impl Drop for InlineHook {
    fn drop(&mut self) {
        self.uninstall();
    }
}

/// Перехват пятибайтового `jmp rel32`-thunk (`E9 xx xx xx xx`).
///
/// Такой thunk стоит между vtable-слотом и настоящим телом функции: слот
/// указывает на thunk, thunk прыгает в тело. Пролога MSVC у тела может не быть
/// (например, у GameCrypt он начинается с `83 EC 08 55 ...`), а десятибайтовый
/// [`InlineHook`] копировал бы вместе с первыми пятью байтами ещё и начало
/// тела — это разрывает относительный переход. Поэтому здесь перезаписываются
/// только пять байт самого thunk, а оригинальный `jmp` сохраняется, чтобы
/// [`restore`](Self::restore) вернул клиенту исходный переход.
///
/// Детур должен иметь то же соглашение о вызове, что и тело, на которое вёл
/// thunk: вызов из vtable приходит именно в thunk, а тот лишь переадресует.
pub struct ThunkHook {
    target: *mut u8,
    effective_detour: *mut u8,
    original: [u8; 5],
    active: bool,
}

/// Подготовленный, но ещё не записанный перехват thunk.
///
/// [`ThunkHook::commit`] только фиксирует пять байт `E9`; вся аллокация и
/// логирование остаются здесь, до заморозки потоков.
pub struct PreparedThunk {
    target: *mut u8,
    effective_detour: *mut u8,
    original: [u8; 5],
}

unsafe impl Send for PreparedThunk {}

// Адрес thunk живёт в адресном пространстве процесса-клиента; поля read-only
// после установки.
unsafe impl Send for ThunkHook {}
unsafe impl Sync for ThunkHook {}

impl ThunkHook {
    /// Ставит `jmp` с thunk-адреса `target` на `detour`, сохранив исходный
    /// пятибайтовый переход.
    ///
    /// Требует, чтобы по `target` стоял `E9 rel32`: иначе это не thunk, и
    /// установка отклоняется (`UnexpectedPrologue`) без записи в код.
    ///
    /// # Safety
    ///
    /// `target` должен указывать на исполняемый `jmp rel32`; `detour` — на
    /// детур с тем же соглашением о вызове. Для дальнего детура выделяется
    /// near stub (см. [`InlineHook`]).
    /// Ставит `jmp` с адреса `target` на `detour`, сохранив оригинальный пролог
    /// в трамплине. Требует, чтобы по `target` был стандартный пролог MSVC.
    ///
    /// # Safety
    ///
    /// `target` должен указывать на начало реальной функции в исполняемой
    /// памяти; `detour` — на корректный детур с тем же соглашением о вызове.
    pub unsafe fn install(target: usize, detour: usize) -> Result<Self, HookError> {
        let prepared = unsafe { Self::prepare(target, detour)? };
        unsafe { Self::commit(prepared) }
    }

    /// Готовит перехват thunk: читает исходный `E9` и при необходимости
    /// выделяет near stub. **Ничего не пишет в код thunk.**
    ///
    /// Аллоцирует память и пишет в лог, поэтому вызывается **до** заморозки
    /// потоков (см. [`InlineHook::prepare`]).
    ///
    /// # Safety
    ///
    /// `target` должен указывать на исполняемый `jmp rel32`; `detour` — на
    /// детур с тем же соглашением о вызове.
    pub unsafe fn prepare(target: usize, detour: usize) -> Result<PreparedThunk, HookError> {
        let target_ptr = target as *mut u8;
        let mut original = [0_u8; 5];
        unsafe {
            std::ptr::copy_nonoverlapping(target_ptr, original.as_mut_ptr(), 5);
        }
        if original[0] != 0xE9 {
            return Err(HookError::UnexpectedPrologue);
        }

        let effective_detour = if InlineHook::rel32_fits(target, detour) {
            detour
        } else {
            diag::log_line(&format!(
                "ThunkHook: detour too far (target=0x{:08x}, detour=0x{:08x}), allocating near stub",
                target, detour
            ));
            let stub = unsafe { InlineHook::alloc_near_stub(target, detour)? };
            stub as usize
        };

        Ok(PreparedThunk {
            target: target_ptr,
            effective_detour: effective_detour as *mut u8,
            original,
        })
    }

    /// Записывает подготовленный перехват thunk.
    ///
    /// Не аллоцирует память, не пишет в лог и не берёт блокировок; безопасен
    /// под заморозкой потоков.
    ///
    /// # Safety
    ///
    /// `prepared` должен быть получен из [`prepare`](Self::prepare) для живого
    /// thunk; повторная фиксация запрещена.
    pub unsafe fn commit(prepared: PreparedThunk) -> Result<Self, HookError> {
        let PreparedThunk {
            target: target_ptr,
            effective_detour,
            original,
        } = prepared;

        let mut old_protect = 0_u32;
        let ok = unsafe {
            VirtualProtect(
                target_ptr as *mut c_void,
                5,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if ok == 0 {
            return Err(HookError::ProtectFailed);
        }

        unsafe {
            let jump = encode_jmp_rel32(target_ptr as usize, effective_detour as usize);
            std::ptr::copy_nonoverlapping(jump.as_ptr(), target_ptr, 5);
            let mut restored = 0_u32;
            VirtualProtect(target_ptr as *mut c_void, 5, old_protect, &mut restored);
            FlushInstructionCache(GetCurrentProcess(), target_ptr as *const c_void, 5);
        }

        Ok(Self {
            target: target_ptr,
            effective_detour,
            original,
            active: true,
        })
    }

    /// Адрес thunk-а, на котором стоит патч.
    pub fn target(&self) -> *mut u8 {
        self.target
    }

    /// Куда фактически ведёт записанный `jmp` (детур или его near stub).
    pub fn effective_detour(&self) -> *mut u8 {
        self.effective_detour
    }

    /// Стоит ли по thunk-адресу по-прежнему наш `jmp` на детур.
    pub fn verify_patched(&self) -> bool {
        if !self.active {
            return false;
        }
        let mut current = [0_u8; 5];
        unsafe {
            std::ptr::copy_nonoverlapping(self.target, current.as_mut_ptr(), 5);
        }
        if current[0] != 0xE9 {
            return false;
        }
        let rel = i32::from_le_bytes([current[1], current[2], current[3], current[4]]);
        let dest = (self.target as usize as i64 + 5 + rel as i64) as usize;
        dest == self.effective_detour as usize
    }

    /// Возвращает исходный пятибайтовый переход по адресу thunk.
    ///
    /// Возвращает `false`, если снять патч не удалось (например,
    /// `VirtualProtect` отказал). Тогда хук остаётся активным, и вызывающий код
    /// не должен считать thunk восстановленным: иначе патч жил бы вечно, а лог
    /// сообщал бы об успехе.
    ///
    /// **Не пишет в лог**: вызывается под заморозкой потоков, где запись в лог
    /// может взять мьютекс, который держит остановленный поток. Причину отказа
    /// логирует вызывающий код после снятия заморозки.
    pub fn restore(&mut self) -> bool {
        if !self.active {
            return true;
        }
        unsafe {
            let mut old_protect = 0_u32;
            if VirtualProtect(
                self.target as *mut c_void,
                5,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                std::ptr::copy_nonoverlapping(self.original.as_ptr(), self.target, 5);
                let mut restored = 0_u32;
                VirtualProtect(self.target as *mut c_void, 5, old_protect, &mut restored);
                FlushInstructionCache(GetCurrentProcess(), self.target as *const c_void, 5);
                self.active = false;
                return true;
            }
        }
        false
    }
}

impl Drop for ThunkHook {
    fn drop(&mut self) {
        // Результат намеренно игнорируется: при отказе `restore` уже записал
        // причину в лог, а сделать в деструкторе больше нечего.
        let _ = self.restore();
    }
}

/// Подготовленный, но ещё не записанный перехват ячейки указателя.
pub struct PreparedSlot {
    slot: *mut u8,
    original: u32,
    detour: u32,
}

unsafe impl Send for PreparedSlot {}

/// Установленный перехват **ячейки указателя** (vtable-слот или иная таблица
/// функций): четыре байта данных с адресом функции заменяются на адрес детура.
///
/// Нужен там, где реализация виртуального метода лежит в постороннем модуле и
/// её код патчить нельзя (в прогоне `0.1.189` слоты крипты `CClientSocket`
/// ведут в `npkscrypt.dll`, страницы которого `VirtualProtect` не открывает),
/// но **сама ячейка** лежит в записываемой секции `.code` образа `Engine.dll`.
/// Тогда перехватывается не код, а указатель на него.
///
/// Детур обязан иметь ровно то же соглашение о вызове, что исходная функция:
/// заменяется только адрес, вызывающий код не меняется.
pub struct SlotHook {
    slot: *mut u8,
    original: u32,
    detour: u32,
    active: bool,
}

unsafe impl Send for SlotHook {}
unsafe impl Sync for SlotHook {}

impl SlotHook {
    /// Читает исходный указатель ячейки. **Ничего не пишет**.
    ///
    /// Не аллоцирует память и не логирует, поэтому пригоден и вне заморозки.
    ///
    /// # Safety
    ///
    /// `slot` должен указывать на четыре читаемых байта в адресном
    /// пространстве процесса; `detour` — на функцию с тем же соглашением о
    /// вызове, что исходная.
    pub unsafe fn prepare(slot: usize, detour: usize) -> Result<PreparedSlot, HookError> {
        let slot_ptr = slot as *mut u8;
        let mut raw = [0_u8; 4];
        unsafe {
            std::ptr::copy_nonoverlapping(slot_ptr, raw.as_mut_ptr(), 4);
        }
        let original = u32::from_le_bytes(raw);
        if original == 0 || original == detour as u32 {
            return Err(HookError::UnexpectedPrologue);
        }
        Ok(PreparedSlot {
            slot: slot_ptr,
            original,
            detour: detour as u32,
        })
    }

    /// Записывает подготовленную подмену указателя.
    ///
    /// Не аллоцирует память и не берёт блокировок; безопасен под заморозкой
    /// потоков.
    ///
    /// # Safety
    ///
    /// `prepared` должен быть получен из [`prepare`](Self::prepare) для живой
    /// ячейки; повторная фиксация запрещена.
    pub unsafe fn commit(prepared: PreparedSlot) -> Result<Self, HookError> {
        let PreparedSlot {
            slot: slot_ptr,
            original,
            detour,
        } = prepared;

        let mut old_protect = 0_u32;
        let ok = unsafe {
            VirtualProtect(
                slot_ptr as *mut c_void,
                4,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            )
        };
        if ok == 0 {
            return Err(HookError::ProtectFailed);
        }

        unsafe {
            let bytes = detour.to_le_bytes();
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), slot_ptr, 4);
            let mut restored = 0_u32;
            VirtualProtect(slot_ptr as *mut c_void, 4, old_protect, &mut restored);
            FlushInstructionCache(GetCurrentProcess(), slot_ptr as *const c_void, 4);
        }

        Ok(Self {
            slot: slot_ptr,
            original,
            detour,
            active: true,
        })
    }

    /// Адрес ячейки, на которой стоит подмена.
    pub fn target(&self) -> *mut u8 {
        self.slot
    }

    /// Адрес нашего детура.
    pub fn detour(&self) -> *mut u8 {
        self.detour as *mut u8
    }

    /// Стоит ли в ячейке по-прежнему наш детур.
    pub fn verify_patched(&self) -> bool {
        if !self.active {
            return false;
        }
        let mut raw = [0_u8; 4];
        unsafe {
            std::ptr::copy_nonoverlapping(self.slot, raw.as_mut_ptr(), 4);
        }
        u32::from_le_bytes(raw) == self.detour
    }

    /// Возвращает исходный указатель в ячейку.
    ///
    /// **Не пишет в лог**: вызывается под заморозкой потоков.
    pub fn restore(&mut self) -> bool {
        if !self.active {
            return true;
        }
        unsafe {
            let mut old_protect = 0_u32;
            if VirtualProtect(
                self.slot as *mut c_void,
                4,
                PAGE_EXECUTE_READWRITE,
                &mut old_protect,
            ) != 0
            {
                let bytes = self.original.to_le_bytes();
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.slot, 4);
                let mut restored = 0_u32;
                VirtualProtect(self.slot as *mut c_void, 4, old_protect, &mut restored);
                FlushInstructionCache(GetCurrentProcess(), self.slot as *const c_void, 4);
                self.active = false;
                return true;
            }
        }
        false
    }
}

impl Drop for SlotHook {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}
