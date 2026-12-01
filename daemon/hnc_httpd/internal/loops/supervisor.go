package loops

import (
	"log"
	"runtime/debug"
	"sync"
	"time"
)

type PanicStat struct {
	Count    uint64 `json:"count"`
	LastUnix int64  `json:"last_unix"`
}

type Supervisor struct {
	mu     sync.Mutex
	panics map[string]PanicStat
}

// Guard reports a panic in the calling goroutine and tells a long-running
// caller whether to restart. The health endpoint only receives counters.
func (s *Supervisor) Guard(name string, run func()) (panicked bool) {
	defer func() {
		if value := recover(); value != nil {
			panicked = true
			s.mu.Lock()
			if s.panics == nil {
				s.panics = make(map[string]PanicStat)
			}
			stat := s.panics[name]
			stat.Count++
			stat.LastUnix = time.Now().Unix()
			s.panics[name] = stat
			s.mu.Unlock()
			log.Printf("background loop %s panicked: %v\n%s", name, value, debug.Stack())
		}
	}()
	run()
	return false
}

// Run restarts a panicking loop with backoff. A normal return means the
// worker has stopped or chosen its documented fallback.
func (s *Supervisor) Run(name string, stop <-chan struct{}, run func()) {
	s.run(name, stop, run, time.Second, 30*time.Second)
}

func (s *Supervisor) run(name string, stop <-chan struct{}, run func(), base, maximum time.Duration) {
	delay := base
	for {
		select {
		case <-stop:
			return
		default:
		}

		start := time.Now()
		if !s.Guard(name, run) {
			return
		}
		if time.Since(start) >= time.Minute {
			delay = base
		}
		timer := time.NewTimer(delay)
		select {
		case <-stop:
			timer.Stop()
			return
		case <-timer.C:
			delay = min(delay*2, maximum)
		}
	}
}

func (s *Supervisor) Snapshot() map[string]PanicStat {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]PanicStat, len(s.panics))
	for name, stat := range s.panics {
		out[name] = stat
	}
	return out
}
