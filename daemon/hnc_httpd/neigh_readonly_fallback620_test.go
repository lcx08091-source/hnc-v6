package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"hnc.io/dpid/neigh"
)

const fallbackMAC620 = "aa:bb:cc:dd:ee:05"

type fallbackLab620 struct {
	t            *testing.T
	dir          string
	now          time.Time
	index, dumps int
	dumpErr      error
	rows         []neigh.Entry
}

func fallbackRow620(index int, ip string, state uint16, age time.Duration) neigh.Entry {
	return neigh.Entry{IfIndex: index, MAC: fallbackMAC620, IP: net.ParseIP(ip), State: state, HasCacheInfo: true, ConfirmedAgo: age}
}

func newFallbackLab620(t *testing.T) *fallbackLab620 {
	t.Helper()
	l := &fallbackLab620{t: t, dir: t.TempDir(), now: time.Unix(1795246800, 0), index: 7}
	if err := os.MkdirAll(filepath.Join(l.dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.dir, "run", "hnc_state"), []byte("ACTIVE:ap0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	installNeighTestHooks(t, &l.now, &sync.Mutex{}, l.index, func(index int) ([]neigh.Entry, error) {
		l.dumps++
		if index != l.index {
			t.Fatalf("dump index %d, want %d", index, l.index)
		}
		return l.rows, l.dumpErr
	})
	neighIfaceIndexFn = func(name string) (int, error) {
		if name != "ap0" {
			t.Fatalf("unexpected interface %s", name)
		}
		if l.index < 1 {
			return 0, errors.New("interface absent")
		}
		return l.index, nil
	}
	return l
}

func (l *fallbackLab620) merge(src map[string]any) map[string]any {
	return mergeNeighReadonlyFallback(l.dir, "", src, l.now.Unix())
}

func (l *fallbackLab620) check(ip string, want int64) {
	l.t.Helper()
	got := l.merge(nil)
	if ip == "" {
		if len(got) != 0 {
			l.t.Fatalf("unexpected fallback %#v at %v", got, l.now)
		}
		return
	}
	row, _ := got[fallbackMAC620].(map[string]any)
	if row["ip"] != ip || row["last_seen"] != float64(want) {
		l.t.Fatalf("got %#v, want %s at %d", row, ip, want)
	}
}

func TestNeighFallback620Generation(t *testing.T) {
	l := newFallbackLab620(t)
	l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.7", neigh.NUDReachable, 0)}
	l.check("192.0.2.7", l.now.Unix())
	l.now = l.now.Add(time.Second)
	l.index = 8
	l.rows = []neigh.Entry{fallbackRow620(8, "192.0.2.8", neigh.NUDReachable, 0)}
	l.check("192.0.2.8", l.now.Unix())
	l.index = 0
	l.check("", 0)
	l.index = 9
	l.rows = []neigh.Entry{fallbackRow620(9, "192.0.2.9", neigh.NUDReachable, 0)}
	l.check("192.0.2.9", l.now.Unix())
	if l.dumps != 3 {
		t.Fatalf("different incarnations: got %d dumps", l.dumps)
	}
}

func TestNeighFallback620RecreatedDuringDump(t *testing.T) {
	l := newFallbackLab620(t)
	neighDumpIfFn = func(index int) ([]neigh.Entry, error) {
		l.dumps++
		l.index = 8
		return []neigh.Entry{fallbackRow620(index, fmt.Sprintf("192.0.2.%d", index), neigh.NUDReachable, 0)}, nil
	}
	l.check("", 0)
	l.check("192.0.2.8", l.now.Unix())
	if l.dumps != 2 {
		t.Fatalf("expected one dump per generation, got %d", l.dumps)
	}
}

func TestNeighFallback620CacheDoesNotMoveConfirmation(t *testing.T) {
	l := newFallbackLab620(t)
	l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.5", neigh.NUDStale, 89*time.Second)}
	observed := l.now.Unix() - 89
	l.check("192.0.2.5", observed)
	l.now = l.now.Add(time.Second)
	l.check("", 0)
	if l.dumps != 1 {
		t.Fatal("aged by polling instead of reusing snapshot")
	}
}

func TestNeighFallback620ConfirmationStates(t *testing.T) {
	for _, state := range []uint16{neigh.NUDReachable, neigh.NUDProbe, neigh.NUDDelay, neigh.NUDStale} {
		t.Run(fmt.Sprint(state), func(t *testing.T) {
			l := newFallbackLab620(t)
			l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.5", state, 91*time.Second)}
			l.check("", 0)
			l.now = l.now.Add(3 * time.Second)
			l.rows[0].ConfirmedAgo = -time.Second
			l.check("", 0)
			l.now = l.now.Add(3 * time.Second)
			l.rows[0].ConfirmedAgo = 7 * time.Second
			l.rows[0].UpdatedAgo = -time.Second
			l.check("", 0)
			l.now = l.now.Add(3 * time.Second)
			l.rows[0].UpdatedAgo = 0
			seen := l.now.Unix() - 7
			l.check("192.0.2.5", seen)
			l.now = l.now.Add(time.Second)
			l.check("192.0.2.5", seen)
			if l.dumps != 4 {
				t.Fatalf("cooldown failed: %d", l.dumps)
			}
		})
	}
}

func TestNeighFallback620UnknownAge(t *testing.T) {
	for _, state := range []uint16{neigh.NUDReachable, neigh.NUDStale, neigh.NUDProbe, neigh.NUDDelay} {
		t.Run(fmt.Sprint(state), func(t *testing.T) {
			l := newFallbackLab620(t)
			l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.5", state, 0)}
			l.rows[0].HasCacheInfo = false
			first := l.now.Unix()
			l.check("192.0.2.5", first)
			l.now = l.now.Add(30 * time.Second)
			l.check("192.0.2.5", first)
			for i := 0; i < 4; i++ {
				l.now = l.now.Add(70 * time.Second)
				l.check("", 0)
			}
			l.rows[0].HasCacheInfo = true
			l.rows[0].State = neigh.NUDReachable
			l.rows[0].ConfirmedAgo = time.Second
			l.now = l.now.Add(3 * time.Second)
			l.check("192.0.2.5", l.now.Unix()-1)
		})
	}
}

func TestNeighFallback620FailurePreservesHistory(t *testing.T) {
	l := newFallbackLab620(t)
	row := fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 0)
	row.HasCacheInfo = false
	l.rows = []neigh.Entry{row}
	l.check("192.0.2.5", l.now.Unix())
	l.now = l.now.Add(2 * time.Minute)
	l.dumpErr = errors.New("dump interrupted")
	for range 10 {
		l.check("", 0)
	}
	if l.dumps != 2 {
		t.Fatalf("retried %d times in one cooldown", l.dumps)
	}
	l.dumpErr = nil
	l.now = l.now.Add(3 * time.Second)
	l.check("", 0)
	l.rows = nil
	l.now = l.now.Add(3 * time.Second)
	l.check("", 0)
	l.rows = []neigh.Entry{row}
	l.now = l.now.Add(3 * time.Second)
	l.check("192.0.2.5", l.now.Unix())
}

func TestNeighFallback620CurrentAddress(t *testing.T) {
	l := newFallbackLab620(t)
	original := map[string]any{"ip": "192.0.2.8", "last_seen": float64(l.now.Unix() - 10)}
	src := map[string]any{fallbackMAC620: original}
	l.rows = []neigh.Entry{
		fallbackRow620(7, "192.0.2.5", neigh.NUDStale, 65*time.Second),
		fallbackRow620(7, "fe80::1", neigh.NUDReachable, 2*time.Second),
	}
	row := l.merge(src)[fallbackMAC620].(map[string]any)
	if row["ip"] != "192.0.2.8" || row["last_seen"] != float64(l.now.Unix()-2) {
		t.Fatalf("IPv6 freshness wrongly transferred to old IPv4: %#v", row)
	}
	if original["ip"] != "192.0.2.8" || original["last_seen"] != float64(l.now.Unix()-10) {
		t.Fatal("source map mutated")
	}
	l.now = l.now.Add(3 * time.Second)
	l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.9", neigh.NUDReachable, 2*time.Second)}
	if updated := l.merge(src)[fallbackMAC620].(map[string]any); updated["ip"] != "192.0.2.9" {
		t.Fatalf("new confirmation rejected: %#v", updated)
	}
}

func TestNeighFallback620AddressOwnership(t *testing.T) {
	l := newFallbackLab620(t)
	src := map[string]any{"aa:bb:cc:dd:ee:09": map[string]any{"ip": "192.0.2.5", "last_seen": float64(l.now.Unix() - 1)}}
	l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.5", neigh.NUDStale, 30*time.Second)}
	if got := l.merge(src); len(got) != 1 {
		t.Fatalf("older owner returned: %#v", got)
	}
}

func TestNeighFallback620LegacyProbeAndRecovery(t *testing.T) {
	l := newFallbackLab620(t)
	row := fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 0)
	row.HasCacheInfo = false
	l.rows = []neigh.Entry{row}
	first := l.now.Unix()
	l.check("192.0.2.5", first)
	for _, state := range []uint16{neigh.NUDStale, neigh.NUDDelay, neigh.NUDProbe} {
		l.rows[0].State = state
		l.now = l.now.Add(15 * time.Second)
		l.check("192.0.2.5", first)
	}
	l.now = l.now.Add(90 * time.Second)
	l.check("", 0)
	l.rows[0].State = neigh.NUDReachable
	l.now = l.now.Add(3 * time.Second)
	l.check("192.0.2.5", l.now.Unix())
}

func TestNeighFallback620HistoryBound(t *testing.T) {
	l := newFallbackLab620(t)
	row := fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 0)
	row.HasCacheInfo = false
	l.rows = []neigh.Entry{row}
	l.check("192.0.2.5", l.now.Unix())
	l.now = l.now.Add(2 * time.Minute)
	for i := 0; i < 1024; i++ {
		l.rows = append(l.rows, fallbackRow620(7, fmt.Sprintf("2001:db8::%x", i+1), neigh.NUDReachable, 0))
	}
	l.check("", 0)
	l.rows = []neigh.Entry{row}
	l.now = l.now.Add(3 * time.Second)
	l.check("", 0)
	l.index = 8
	l.rows[0].IfIndex = 8
	l.check("192.0.2.5", l.now.Unix())
}

func TestNeighFallback620StableAddressChoice(t *testing.T) {
	l := newFallbackLab620(t)
	l.rows = []neigh.Entry{
		fallbackRow620(7, "192.0.2.4", neigh.NUDReachable, 20*time.Second),
		fallbackRow620(7, "192.0.2.6", neigh.NUDStale, 10*time.Second),
		fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 10*time.Second),
		fallbackRow620(7, "192.0.2.8", neigh.NUDReachable, 10*time.Second),
	}
	l.check("192.0.2.5", l.now.Unix()-10)
	for i := 0; i < 2; i++ {
		l.rows[i], l.rows[3-i] = l.rows[3-i], l.rows[i]
	}
	l.now = l.now.Add(3 * time.Second)
	l.check("192.0.2.5", l.now.Unix()-10)
	l.rows = []neigh.Entry{
		fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 1*time.Second),
		fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 1*time.Second),
	}
	l.rows[1].MAC = "aa:bb:cc:dd:ee:06"
	l.now = l.now.Add(3 * time.Second)
	l.check("", 0)
}

func TestNeighFallback620FreshDevicesNeedNoLookup(t *testing.T) {
	l := newFallbackLab620(t)
	path := filepath.Join(l.dir, "data", "devices.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, l.now, l.now); err != nil {
		t.Fatal(err)
	}
	l.rows = []neigh.Entry{fallbackRow620(7, "192.0.2.5", neigh.NUDReachable, 0)}
	indexFn := neighIfaceIndexFn
	lookups := 0
	neighIfaceReadyFn = func(string) bool { lookups++; return true }
	neighIfaceIndexFn = func(name string) (int, error) { lookups++; return indexFn(name) }
	l.now = l.now.Add(45 * time.Second)
	l.check("", 0)
	if lookups != 0 || l.dumps != 0 {
		t.Fatalf("fresh table triggered %d lookups and %d dumps", lookups, l.dumps)
	}
	l.now = l.now.Add(time.Second)
	l.check("192.0.2.5", l.now.Unix())
	if l.dumps != 1 {
		t.Fatalf("stale table did not trigger exactly one dump: %d", l.dumps)
	}
}
