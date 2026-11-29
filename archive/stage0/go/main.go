package main

/*
#include <windows.h>
#include <stdint.h>
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	// Версия протокола канала. ABI экспортов DLL остаётся отдельной версией.
	protocolVersion = 2
	abiVersion      = 1
	adapterLangGo   = 1

	hello       = 1
	setMarker   = 2
	snapshot    = 3
	windowState = 4
	sessionInfo = 5
	holdRequest = 6
	versionInfo = 7
	adapterInfo = 8

	response    = 100
	windowEvent = 101
	errorReply  = 102

	maxHoldMs = 60000

	// Недостающие в syscall константы Windows.
	ERROR_PIPE_CONNECTED        = syscall.Errno(535)
	ERROR_NO_DATA               = syscall.Errno(232)
	ERROR_MORE_DATA             = syscall.Errno(234)
	FILE_FLAG_FIRST_PIPE_INST   = 0x00080000
	PIPE_ACCESS_DUPLEX          = 0x00000003
	maxPipeCreateAttempts       = 50
)

var (
	minimized      atomic.Uint32
	currentMarker  atomic.Uint32
	currentSession atomic.Uint32
	sessionCounter atomic.Uint32
	pipeConnected  atomic.Bool
	initOnce       sync.Once
	writeMu        sync.Mutex
	activePipe     syscall.Handle
	windowEvents   = make(chan uint32, 64)
	logMu          sync.Mutex
	logFile        *os.File
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	advapi32 = syscall.NewLazyDLL("advapi32.dll")

	createPipe     = kernel32.NewProc("CreateNamedPipeW")
	connectPipe    = kernel32.NewProc("ConnectNamedPipe")
	disconnectPipe = kernel32.NewProc("DisconnectNamedPipe")
	localFree      = kernel32.NewProc("LocalFree")
	getTickCount64 = kernel32.NewProc("GetTickCount64")
	setWindowText  = user32.NewProc("SetWindowTextW")
	isIconic       = user32.NewProc("IsIconic")
	convertSd      = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
)

//export Stage0Version
func Stage0Version() C.uint { return abiVersion }

//export Stage0Lang
func Stage0Lang() C.uint { return adapterLangGo }

//export Stage0SetMarker
func Stage0SetMarker(marker C.uint) C.uint {
	previous := currentMarker.Swap(uint32(marker))
	logf("adapter phase=set_marker value=%d previous=%d", uint32(marker), previous)
	return C.uint(previous)
}

//export Stage0Marker
func Stage0Marker() C.uint {
	return C.uint(currentMarker.Load())
}

//export Stage0ObserveWindow
func Stage0ObserveWindow(state C.uint) C.uint {
	minimized.Store(uint32(state))
	return state
}

//export Stage0Snapshot
func Stage0Snapshot() C.uint {
	return C.uint(minimized.Load())
}

//export Stage0Init
func Stage0Init(hwnd C.uintptr_t) C.int {
	initOnce.Do(func() {
		openLog()
		logf("adapter phase=start lang=go hwnd=0x%x abi=%d protocol=%d", uintptr(hwnd), abiVersion, protocolVersion)
		go runPipeServer(uintptr(hwnd))
		go pollWindowState(uintptr(hwnd))
	})
	return 0
}

func openLog() {
	path := filepath.Join(os.TempDir(), fmt.Sprintf("lineage2-stage0-adapter-%d.log", os.Getpid()))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		logFile = file
	}
}

func logf(format string, args ...any) {
	if logFile == nil {
		return
	}
	line := fmt.Sprintf(format, args...)
	tick, _, _ := getTickCount64.Call()
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Fprintf(logFile, "tick_ms=%d pid=%d %s\n", tick, os.Getpid(), line)
	_ = logFile.Sync()
}

func runPipeServer(hwnd uintptr) {
	pid := os.Getpid()
	name := fmt.Sprintf(`\\.\pipe\lineage2-stage0-%d`, pid)

	sd, _ := syscall.UTF16PtrFromString("D:P(A;;GA;;;OW)(A;;GA;;;SY)")
	var secAttr syscall.SecurityAttributes
	var descriptor uintptr
	r1, _, _ := convertSd.Call(uintptr(unsafe.Pointer(sd)), uintptr(1), uintptr(unsafe.Pointer(&descriptor)), 0)
	if r1 == 0 {
		logf("adapter phase=pipe_failed reason=security_descriptor")
		return
	}
	secAttr.Length = uint32(unsafe.Sizeof(secAttr))
	secAttr.SecurityDescriptor = descriptor
	defer localFree.Call(descriptor)

	pipeName, _ := syscall.UTF16PtrFromString(name)

	var lastErr error
	for attempt := 0; attempt < maxPipeCreateAttempts; attempt++ {
		h, _, err := createPipe.Call(
			uintptr(unsafe.Pointer(pipeName)),
			uintptr(PIPE_ACCESS_DUPLEX|FILE_FLAG_FIRST_PIPE_INST),
			uintptr(4|2|1|8), // PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS
			1, 4096, 4096, 0, uintptr(unsafe.Pointer(&secAttr)),
		)
		if h != uintptr(syscall.InvalidHandle) {
			activePipe = syscall.Handle(h)
			break
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	if activePipe == 0 {
		logf("adapter phase=pipe_failed reason=create_pipe error=%v", lastErr)
		return
	}
	logf("adapter phase=pipe_ready lang=go name=%s", name)

	buf := make([]byte, 16)
	for {
		for !pipeConnected.Load() {
			r1, _, err := connectPipe.Call(uintptr(activePipe), 0)
			if r1 != 0 || err == ERROR_PIPE_CONNECTED {
				pipeConnected.Store(true)
				break
			}
			if err == ERROR_NO_DATA {
				disconnectPipe.Call(uintptr(activePipe))
			}
			time.Sleep(10 * time.Millisecond)
		}

		// Новое соединение получает собственный идентификатор и собственную
		// последовательность событий. События, произошедшие до подключения,
		// в новую сессию не переносятся.
		drainWindowEvents(false, nil)
		currentSession.Store(newSessionID())
		sequence := uint32(0)
		handshakeDone := false
		logf("adapter phase=pipe_connected session=%08x", currentSession.Load())

		for pipeConnected.Load() {
			if handshakeDone {
				if !drainWindowEvents(true, &sequence) {
					break
				}
			}
			n, err := syscall.Read(activePipe, buf)
			if err != nil {
				if err == ERROR_NO_DATA {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				if err == ERROR_MORE_DATA {
					logf("adapter phase=frame_oversize")
				} else {
					logf("adapter phase=read_failed error=%v", err)
				}
				pipeConnected.Store(false)
				break
			}
			if n != 16 {
				logf("adapter phase=frame_size actual=%d", n)
				pipeConnected.Store(false)
				break
			}

			ver := binary.LittleEndian.Uint32(buf[0:4])
			kind := binary.LittleEndian.Uint32(buf[4:8])
			id := binary.LittleEndian.Uint32(buf[8:12])
			value := binary.LittleEndian.Uint32(buf[12:16])

			if ver != protocolVersion || (!handshakeDone && kind != hello) {
				sendMsg(errorReply, id, 12)
				continue
			}

			switch kind {
			case hello:
				handshakeDone = true
				drainWindowEvents(false, nil)
				sendMsg(response, id, uint32(pid))
			case snapshot:
				sendMsg(response, id, currentMarker.Load())
			case windowState:
				sendMsg(response, id, minimized.Load())
			case sessionInfo:
				sendMsg(response, id, currentSession.Load())
			case versionInfo:
				sendMsg(response, id, uint32(protocolVersion)<<16|abiVersion)
			case adapterInfo:
				sendMsg(response, id, adapterLangGo)
			case setMarker:
				previous := currentMarker.Swap(value)
				if !updateWindowTitle(hwnd) {
					currentMarker.Store(previous)
					sendMsg(errorReply, id, 3)
					continue
				}
				logf("adapter phase=marker_applied value=%d previous=%d", value, previous)
				sendMsg(response, id, value)
			case holdRequest:
				holdMs := value
				if holdMs == 0 {
					holdMs = 1
				} else if holdMs > maxHoldMs {
					holdMs = maxHoldMs
				}
				logf("adapter phase=hold_begin id=%d ms=%d", id, holdMs)
				time.Sleep(time.Duration(holdMs) * time.Millisecond)
				logf("adapter phase=hold_end id=%d", id)
				sendMsg(response, id, holdMs)
			default:
				sendMsg(errorReply, id, 13)
			}
		}

		disconnectPipe.Call(uintptr(activePipe))
		pipeConnected.Store(false)
		drainWindowEvents(false, nil)
		logf("adapter phase=pipe_disconnected session=%08x", currentSession.Load())
	}
}

func drainWindowEvents(send bool, sequence *uint32) bool {
	for {
		select {
		case state := <-windowEvents:
			if !send {
				continue
			}
			*sequence = *sequence + 1
			if !sendMsg(windowEvent, *sequence, state) {
				return false
			}
		default:
			return true
		}
	}
}

func newSessionID() uint32 {
	counter := sessionCounter.Add(1)
	id := uint32(time.Now().UnixNano()) ^ (uint32(os.Getpid()) << 16) ^ counter
	if id == 0 {
		id = 1
	}
	return id
}

func updateWindowTitle(hwnd uintptr) bool {
	m := currentMarker.Load()
	title := fmt.Sprintf("PID %d | Marker %d", os.Getpid(), m)
	if m == 0 {
		title = fmt.Sprintf("PID %d | Marker cleared", os.Getpid())
	}
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	start := time.Now()
	r1, _, err := setWindowText.Call(hwnd, uintptr(unsafe.Pointer(titlePtr)))
	elapsedUs := time.Since(start).Microseconds()
	ok := r1 != 0
	if !ok {
		logf("adapter phase=window_title_failed value=%d elapsed_us=%d error=%v title=%q", m, elapsedUs, err, title)
		return false
	}
	logf("adapter phase=window_title value=%d elapsed_us=%d title=%q", m, elapsedUs, title)
	return true
}

func sendMsg(kind, id, value uint32) bool {
	if !pipeConnected.Load() {
		return false
	}
	var data [16]byte
	binary.LittleEndian.PutUint32(data[0:], protocolVersion)
	binary.LittleEndian.PutUint32(data[4:], kind)
	binary.LittleEndian.PutUint32(data[8:], id)
	binary.LittleEndian.PutUint32(data[12:], value)

	// Поток опроса окна и поток канала пишут в один дескриптор. Блокировка
	// сохраняет границы сообщений и порядок событий внутри соединения.
	writeMu.Lock()
	defer writeMu.Unlock()
	if !pipeConnected.Load() {
		return false
	}
	n, err := syscall.Write(activePipe, data[:])
	if err != nil || n != len(data) {
		logf("adapter phase=write_failed kind=%d id=%d written=%d error=%v", kind, id, n, err)
		pipeConnected.Store(false)
		return false
	}
	return true
}

func pollWindowState(hwnd uintptr) {
	r1, _, _ := isIconic.Call(hwnd)
	var lastState uint32
	if r1 != 0 {
		lastState = 1
	}
	minimized.Store(lastState)
	logf("adapter phase=window_initial minimized=%d", lastState)

	for {
		time.Sleep(50 * time.Millisecond)
		r1, _, _ := isIconic.Call(hwnd)
		var state uint32
		if r1 != 0 {
			state = 1
		}
		if state != lastState {
			lastState = state
			minimized.Store(state)
			logf("adapter phase=window_state minimized=%d", state)
			select {
			case windowEvents <- state:
			default:
				logf("adapter phase=event_dropped minimized=%d", state)
			}
		}
	}
}

func main() {}
