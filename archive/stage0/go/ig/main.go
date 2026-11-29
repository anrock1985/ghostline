package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	protocolVersion = 2
	abiVersion      = 1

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

	defaultMarker  = 731
	defaultTimeout = 5000
	defaultHold    = 10000
	watchTimeout   = 120 * time.Second
	slowDrain      = 5 * time.Second
	maxSamples     = 10000
	maxTimeoutMs   = 600000
	maxHoldMs      = 600000

	ERROR_NO_DATA   = syscall.Errno(232)
	ERROR_MORE_DATA = syscall.Errno(234)
)

var errTimeout = errors.New("request timeout")

var (
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	pipeServerPID = kernel32.NewProc("GetNamedPipeServerProcessId")
	setPipeMode   = kernel32.NewProc("SetNamedPipeHandleState")
	getTickCount  = kernel32.NewProc("GetTickCount64")
)

// failure отделяет «запрос не отправлен» от «запрос отправлен, исход неизвестен».
type failure struct {
	outcome   string
	operation uint32
	id        uint32
	err       error
}

func (f *failure) Error() string {
	return fmt.Sprintf("%s operation=%d id=%d: %v", f.outcome, f.operation, f.id, f.err)
}

func (f *failure) Unwrap() error { return f.err }

type session struct {
	pipe       *os.File
	handle     syscall.Handle
	sequence   uint32
	timeout    time.Duration
	generation int
	id         uint32
}

func tick() uint64 {
	value, _, _ := getTickCount.Call()
	return uint64(value)
}

func connect(pid uint32, timeout time.Duration, generation int) (*session, error) {
	name := fmt.Sprintf(`\\.\pipe\lineage2-stage0-%d`, pid)
	deadline := time.Now().Add(6 * time.Second)
	for {
		file, err := os.OpenFile(name, os.O_RDWR, 0)
		if err == nil {
			var server uint32
			ok, _, queryErr := pipeServerPID.Call(file.Fd(), uintptr(unsafe.Pointer(&server)))
			if ok == 0 || server != pid {
				file.Close()
				return nil, fmt.Errorf("pipe server PID mismatch expected=%d actual=%d status=%v", pid, server, queryErr)
			}

			// Неблокирующий режим позволяет проверять тайм-аут запроса,
			// не оставляя поток чтения заблокированным навсегда.
			var mode uint32 = 3 // PIPE_READMODE_MESSAGE | PIPE_NOWAIT
			applied, _, modeErr := setPipeMode.Call(file.Fd(), uintptr(unsafe.Pointer(&mode)), 0, 0)
			if applied == 0 {
				file.Close()
				return nil, fmt.Errorf("SetNamedPipeHandleState: %v", modeErr)
			}

			return &session{
				pipe:       file,
				handle:     syscall.Handle(file.Fd()),
				timeout:    timeout,
				generation: generation,
			}, nil
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (s *session) readFrame(deadline time.Time) (kind, id, value uint32, err error) {
	var data [16]byte
	for {
		n, readErr := syscall.Read(s.handle, data[:])
		if readErr == nil {
			if n != len(data) {
				return 0, 0, 0, fmt.Errorf("short frame: %d bytes", n)
			}
			if binary.LittleEndian.Uint32(data[:4]) != protocolVersion {
				return 0, 0, 0, errors.New("unexpected protocol version")
			}
			kind = binary.LittleEndian.Uint32(data[4:8])
			id = binary.LittleEndian.Uint32(data[8:12])
			value = binary.LittleEndian.Uint32(data[12:])
			if kind == windowEvent {
				if id != s.sequence+1 || value > 1 {
					return 0, 0, 0, errors.New("invalid event sequence or value")
				}
				s.sequence = id
				fmt.Printf("ig event=window_state sequence=%d minimized=%d generation=%d session=%08x tick_ms=%d\n",
					id, value, s.generation, s.id, tick())
			}
			return kind, id, value, nil
		}
		if readErr == ERROR_NO_DATA {
			if time.Now().After(deadline) {
				return 0, 0, 0, errTimeout
			}
			time.Sleep(time.Millisecond)
			continue
		}
		if readErr == ERROR_MORE_DATA {
			return 0, 0, 0, errors.New("oversized frame")
		}
		return 0, 0, 0, readErr
	}
}

func (s *session) writeFrame(version, kind, id, value uint32) error {
	var data [16]byte
	for index, field := range [...]uint32{version, kind, id, value} {
		binary.LittleEndian.PutUint32(data[4*index:], field)
	}
	written, err := syscall.Write(s.handle, data[:])
	if err != nil {
		return err
	}
	if written != len(data) {
		return errors.New("short pipe write")
	}
	return nil
}

func (s *session) exchange(version, kind, id, value, expectedReply uint32) (uint32, error) {
	start := time.Now()
	if err := s.writeFrame(version, kind, id, value); err != nil {
		return 0, &failure{outcome: "not_sent", operation: kind, id: id, err: err}
	}
	deadline := start.Add(s.timeout)
	for {
		reply, requestID, result, err := s.readFrame(deadline)
		if err != nil {
			fmt.Printf("ig phase=connection_lost generation=%d session=%08x tick_ms=%d reason=%v\n",
				s.generation, s.id, tick(), err)
			return 0, &failure{outcome: "unknown", operation: kind, id: id, err: err}
		}
		if reply == windowEvent {
			continue
		}
		if reply != expectedReply || requestID != id {
			return 0, fmt.Errorf("unexpected reply kind=%d id=%d result=%d", reply, requestID, result)
		}
		fmt.Printf("ig phase=response operation=%d id=%d value=%d rtt_us=%d tick_ms=%d\n",
			kind, id, result, time.Since(start).Microseconds(), tick())
		return result, nil
	}
}

func (s *session) request(kind, id, value uint32) (uint32, error) {
	return s.exchange(protocolVersion, kind, id, value, response)
}

func (s *session) verify(kind, id, input, expected uint32) error {
	actual, err := s.request(kind, id, input)
	if err != nil {
		return err
	}
	if actual != expected {
		return fmt.Errorf("operation %d returned %d, expected %d", kind, actual, expected)
	}
	return nil
}

func (s *session) readInfo(id uint32) error {
	sessionID, err := s.request(sessionInfo, id, 0)
	if err != nil {
		return err
	}
	s.id = sessionID
	fmt.Printf("ig phase=session generation=%d id=%08x tick_ms=%d\n", s.generation, sessionID, tick())
	return nil
}

func (s *session) readVersion(id uint32) error {
	value, err := s.request(versionInfo, id, 0)
	if err != nil {
		return err
	}
	protocol := value >> 16
	abi := value & 0xffff
	fmt.Printf("ig phase=version protocol=%d adapter_abi=%d tick_ms=%d\n", protocol, abi, tick())
	if protocol != protocolVersion || abi != abiVersion {
		return fmt.Errorf("unsupported contract protocol=%d abi=%d", protocol, abi)
	}
	return nil
}

func adapterLangName(id uint32) string {
	switch id {
	case 1:
		return "go"
	case 2:
		return "rust"
	default:
		return "unknown"
	}
}

func (s *session) readAdapterInfo(id uint32) error {
	value, err := s.request(adapterInfo, id, 0)
	if err != nil {
		return err
	}
	fmt.Printf("ig phase=adapter lang=%s id=%d tick_ms=%d\n", adapterLangName(value), value, tick())
	return nil
}

func (s *session) exercise(pid, samples, marker uint32, generation int, watch bool) error {
	if err := s.verify(hello, 1, 0, pid); err != nil {
		return err
	}
	if err := s.readInfo(2); err != nil {
		return err
	}
	if err := s.readVersion(3); err != nil {
		return err
	}
	if err := s.readAdapterInfo(30001); err != nil {
		return err
	}

	if generation == 1 {
		for _, test := range [...]struct{ revision, operation, expected uint32 }{
			{protocolVersion + 1, hello, 12},
			{protocolVersion, 99, 13},
		} {
			result, err := s.exchange(test.revision, test.operation, 20000+test.expected, 0, errorReply)
			if err != nil {
				return err
			}
			if result != test.expected {
				return fmt.Errorf("wrong diagnostic code: got %d expected %d", result, test.expected)
			}
		}
		if err := s.verify(setMarker, 4, marker, marker); err != nil {
			return err
		}
		fmt.Printf("ig phase=marker_set value=%d tick_ms=%d\n", marker, tick())
		for index := uint32(0); index < samples; index++ {
			if err := s.verify(snapshot, index+5, 0, marker); err != nil {
				return err
			}
		}
		return nil
	}

	if err := s.verify(snapshot, 2, 0, marker); err != nil {
		return err
	}
	initial, err := s.request(windowState, 4, 0)
	if err != nil {
		return err
	}
	fmt.Printf("ig phase=window_initial minimized=%d tick_ms=%d\n", initial, tick())
	if watch {
		fmt.Printf("ig phase=watch_ready marker=%d action=minimize_then_restore_host timeout_ms=%d tick_ms=%d\n",
			marker, watchTimeout.Milliseconds(), tick())
		// Ждём именно пару переходов: сворачивание, затем восстановление.
		// Начальное состояние не засчитывается, иначе одно действие оператора
		// могло бы закрыть проверку одним событием.
		sawMinimize := false
		deadline := time.Now().Add(watchTimeout)
		for {
			kind, _, value, err := s.readFrame(deadline)
			if err != nil {
				return &failure{outcome: "unknown", operation: 0, id: 0, err: fmt.Errorf("watch: %w", err)}
			}
			if kind != windowEvent {
				continue
			}
			if value == 1 {
				sawMinimize = true
			} else if sawMinimize {
				break
			}
		}
	}
	if err := s.verify(setMarker, 5, 0, 0); err != nil {
		return err
	}
	fmt.Printf("ig phase=marker_cleared tick_ms=%d\n", tick())
	return nil
}

func runAuto(pid, samples, marker uint32, timeout time.Duration, watch bool) error {
	var firstSession uint32
	for generation := 1; generation <= 2; generation++ {
		s, err := connect(pid, timeout, generation)
		if err != nil {
			return err
		}
		fmt.Printf("ig phase=connected generation=%d host_pid=%d timeout_ms=%d tick_ms=%d\n",
			generation, pid, timeout.Milliseconds(), tick())
		err = s.exercise(pid, samples, marker, generation, watch)
		closeErr := s.pipe.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		if generation == 1 {
			firstSession = s.id
		} else if s.id == firstSession {
			return errors.New("ERR-STAGE0-023 session id did not change after reconnect")
		}
	}
	return nil
}

func runSnapshot(pid uint32, timeout time.Duration) error {
	s, err := connect(pid, timeout, 1)
	if err != nil {
		return err
	}
	defer s.pipe.Close()
	if err := s.verify(hello, 1, 0, pid); err != nil {
		return err
	}
	if err := s.readInfo(2); err != nil {
		return err
	}
	if err := s.readVersion(3); err != nil {
		return err
	}
	if err := s.readAdapterInfo(30001); err != nil {
		return err
	}
	value, err := s.request(snapshot, 4, 0)
	if err != nil {
		return err
	}
	fmt.Printf("ig phase=snapshot value=%d session=%08x tick_ms=%d\n", value, s.id, tick())
	return nil
}

func runVisible(pid, marker, holdMs uint32, timeout time.Duration) error {
	s, err := connect(pid, timeout, 1)
	if err != nil {
		return err
	}
	defer s.pipe.Close()
	if err := s.verify(hello, 1, 0, pid); err != nil {
		return err
	}
	if err := s.readInfo(2); err != nil {
		return err
	}
	if err := s.readVersion(3); err != nil {
		return err
	}
	if err := s.readAdapterInfo(30001); err != nil {
		return err
	}
	if err := s.verify(setMarker, 4, marker, marker); err != nil {
		return err
	}
	fmt.Printf("ig phase=marker_visible value=%d hold_ms=%d session=%08x tick_ms=%d\n",
		marker, holdMs, s.id, tick())
	time.Sleep(time.Duration(holdMs) * time.Millisecond)
	value, err := s.request(snapshot, 5, 0)
	if err != nil {
		return err
	}
	if value != marker {
		return fmt.Errorf("snapshot after hold returned %d, expected %d", value, marker)
	}
	fmt.Printf("ig phase=marker_snapshot value=%d tick_ms=%d\n", value, tick())
	if err := s.verify(setMarker, 6, 0, 0); err != nil {
		return err
	}
	fmt.Printf("ig phase=marker_cleared tick_ms=%d\n", tick())
	return nil
}

func runHold(pid, holdMs uint32, timeout time.Duration) error {
	s, err := connect(pid, timeout, 1)
	if err != nil {
		return err
	}
	defer s.pipe.Close()
	if err := s.verify(hello, 1, 0, pid); err != nil {
		return err
	}
	if err := s.readInfo(2); err != nil {
		return err
	}
	if err := s.readVersion(3); err != nil {
		return err
	}
	if err := s.readAdapterInfo(30001); err != nil {
		return err
	}
	start := time.Now()
	if err := s.writeFrame(protocolVersion, holdRequest, 4, holdMs); err != nil {
		return &failure{outcome: "not_sent", operation: holdRequest, id: 4, err: err}
	}
	fmt.Printf("ig phase=hold_sent operation=%d id=4 value=%d timeout_ms=%d session=%08x tick_ms=%d\n",
		holdRequest, holdMs, timeout.Milliseconds(), s.id, tick())
	deadline := start.Add(s.timeout)
	for {
		reply, requestID, result, err := s.readFrame(deadline)
		if err != nil {
			fmt.Printf("ig phase=connection_lost generation=%d session=%08x tick_ms=%d reason=%v\n",
				s.generation, s.id, tick(), err)
			return &failure{outcome: "unknown", operation: holdRequest, id: 4, err: err}
		}
		if reply == windowEvent {
			continue
		}
		if reply != response || requestID != 4 {
			return fmt.Errorf("unexpected reply kind=%d id=%d result=%d", reply, requestID, result)
		}
		fmt.Printf("ig phase=response operation=%d id=4 value=%d rtt_us=%d tick_ms=%d\n",
			holdRequest, result, time.Since(start).Microseconds(), tick())
		fmt.Printf("ig phase=hold_completed value=%d tick_ms=%d\n", result, tick())
		return nil
	}
}

func runSlow(pid, delayMs uint32, timeout time.Duration) error {
	s, err := connect(pid, timeout, 1)
	if err != nil {
		return err
	}
	defer s.pipe.Close()
	if err := s.verify(hello, 1, 0, pid); err != nil {
		return err
	}
	if err := s.readInfo(2); err != nil {
		return err
	}
	if err := s.readVersion(3); err != nil {
		return err
	}
	if err := s.readAdapterInfo(30001); err != nil {
		return err
	}
	fmt.Printf("ig phase=slow_ready delay_ms=%d session=%08x tick_ms=%d\n", delayMs, s.id, tick())
	time.Sleep(time.Duration(delayMs) * time.Millisecond)

	deadline := time.Now().Add(slowDrain)
	events := 0
	for {
		kind, _, _, err := s.readFrame(deadline)
		if err != nil {
			if err == errTimeout {
				break
			}
			fmt.Printf("ig phase=slow_connection_lost events=%d session=%08x tick_ms=%d reason=%v\n",
				events, s.id, tick(), err)
			return errSlowConnectionLost
		}
		if kind == windowEvent {
			events++
		}
	}
	fmt.Printf("ig phase=slow_drained events=%d session=%08x tick_ms=%d\n", events, s.id, tick())
	if err := s.verify(snapshot, 4, 0, 0); err != nil {
		return err
	}
	fmt.Printf("ig phase=slow_recovered tick_ms=%d\n", tick())
	return nil
}

var errSlowConnectionLost = errors.New("slow receiver lost the session")

func run(pid, samples, marker, holdMs uint32, mode string, timeout time.Duration) error {
	switch mode {
	case "auto", "watch":
		return runAuto(pid, samples, marker, timeout, mode == "watch")
	case "snapshot":
		return runSnapshot(pid, timeout)
	case "visible":
		return runVisible(pid, marker, holdMs, timeout)
	case "hold":
		return runHold(pid, holdMs, timeout)
	case "slow":
		return runSlow(pid, holdMs, timeout)
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
}

func parseUint(name, raw string, min, max uint64) (uint32, error) {
	value, err := strconv.ParseUint(raw, 10, 32)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("invalid %s %q", name, raw)
	}
	return uint32(value), nil
}

func main() {
	if len(os.Args) < 4 || len(os.Args) > 7 {
		fmt.Fprintln(os.Stderr, "Usage: stage0-ig.exe HOST_PID SAMPLES auto|watch|snapshot|visible|hold|slow [MARKER] [TIMEOUT_MS] [HOLD_MS]")
		os.Exit(2)
	}
	pid, pidErr := parseUint("PID", os.Args[1], 1, 1<<32-1)
	samples, samplesErr := parseUint("sample count", os.Args[2], 0, maxSamples)
	mode := os.Args[3]
	validMode := mode == "auto" || mode == "watch" || mode == "snapshot"
	validMode = validMode || mode == "visible" || mode == "hold" || mode == "slow"
	if pidErr != nil || samplesErr != nil || !validMode {
		fmt.Fprintln(os.Stderr, "ERR-STAGE0-020 invalid PID, sample count or mode")
		os.Exit(2)
	}
	marker := uint32(defaultMarker)
	timeoutMs := uint32(defaultTimeout)
	holdMs := uint32(defaultHold)
	var err error
	if len(os.Args) >= 5 {
		if marker, err = parseUint("marker", os.Args[4], 1, 1<<32-1); err != nil {
			fmt.Fprintf(os.Stderr, "ERR-STAGE0-020 %v\n", err)
			os.Exit(2)
		}
	}
	if len(os.Args) >= 6 {
		if timeoutMs, err = parseUint("timeout", os.Args[5], 100, maxTimeoutMs); err != nil {
			fmt.Fprintf(os.Stderr, "ERR-STAGE0-020 %v\n", err)
			os.Exit(2)
		}
	}
	if len(os.Args) >= 7 {
		if holdMs, err = parseUint("hold", os.Args[6], 1, maxHoldMs); err != nil {
			fmt.Fprintf(os.Stderr, "ERR-STAGE0-020 %v\n", err)
			os.Exit(2)
		}
	}

	fmt.Printf("ig phase=start language=go pid=%d samples=%d mode=%s marker=%d timeout_ms=%d hold_ms=%d protocol=%d tick_ms=%d\n",
		os.Getpid(), samples, mode, marker, timeoutMs, holdMs, protocolVersion, tick())
	if err := run(pid, samples, marker, holdMs, mode, time.Duration(timeoutMs)*time.Millisecond); err != nil {
		if errors.Is(err, errSlowConnectionLost) {
			os.Exit(23)
		}
		var f *failure
		if errors.As(err, &f) {
			fmt.Printf("ig phase=request_outcome=%s operation=%d id=%d reason=%v tick_ms=%d\n",
				f.outcome, f.operation, f.id, f.err, tick())
			if f.outcome == "unknown" {
				os.Exit(22)
			}
			os.Exit(21)
		}
		fmt.Fprintf(os.Stderr, "ERR-STAGE0-021 %v\n", err)
		os.Exit(21)
	}
	fmt.Printf("ig phase=passed tick_ms=%d\n", tick())
}
