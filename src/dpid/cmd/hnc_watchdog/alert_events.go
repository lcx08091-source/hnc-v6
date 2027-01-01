package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"time"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/clockhwm"
	"hnc.io/dpid/runfs"
)

const (
	alertMergeWindow = time.Second
	// devscan already ages out inactive neighbours after 90 s. Allow a
	// further grace period for an interface restart or a temporary empty dump.
	alertLeaveGrace = 15 * time.Second
)

// m4WriteMu protects the last publication. Its map is an immutable copy from
// SnapshotLastSeen. Keep only one wake, even while the scanner is busy.
type alertPublication struct {
	gen    uint64
	seen   map[string]int64
	source os.FileInfo
	owner  *m4GoRunner // nil only after successful hotspot cleanup
	index  int32
	ports  *m4WiFiPorts
}

var (
	alertWake   = make(chan bool, 1)
	alertLatest alertPublication
)

// A same-name interface can be rebuilt without replacing the runner. A
// failed dump or a new ifindex revokes permission to interpret an empty table.
func (p alertPublication) currentLocked() bool {
	if p.gen == 0 || p.gen != m4CurrentWriteGen {
		return false
	}
	r := p.owner
	return r == nil || p.index > 0 && p.index == r.atomicIfIdx.Load() &&
		p.index == r.alertSyncIndex.Load() && (r.stopCtx == nil || r.stopCtx.Err() == nil)
}

func (r *m4GoRunner) publishAlertsLocked(seen map[string]int64) {
	p := alertPublication{gen: r.writeGen, seen: seen, source: r.jsonSource, owner: r, index: r.alertSyncIndex.Load(), ports: r.ports.Load()}
	if p.currentLocked() {
		publishAlertsLocked(p)
	}
}

func sameAlertMembers(a, b map[string]int64) bool {
	if len(a) != len(b) {
		return false
	}
	for mac := range a {
		if _, ok := b[mac]; !ok {
			return false
		}
	}
	return true
}

func publishAlertsLocked(p alertPublication) {
	old := alertLatest
	alertLatest = p
	if old.gen != 0 && old.owner == p.owner && old.index == p.index && sameAlertMembers(old.seen, p.seen) {
		return // timestamp, hostname and counter changes are not arrivals
	}
	select {
	// Preserve an empty first sync even if the first client arrives inside
	// the coalescing window. Interface retirement alone is not such evidence.
	case alertWake <- p.owner != nil && len(p.seen) == 0:
	default:
	}
}

func readAlertDevices(now time.Time) map[string]alert.Device {
	m4WriteMu.Lock()
	p := alertLatest
	current := p.currentLocked()
	m4WriteMu.Unlock()
	if !current || !clockhwm.FileSane(filepath.Join(filepath.Dir(m4DevicesJSON), "clock_hwm"), now.Unix()) {
		return nil
	}
	state := readState()
	if p.owner == nil {
		// A replacement interface also clears both files. Do not interpret it
		// as a disconnect while the hotspot is still active or state is unknown.
		if state.kind == statePending {
			return map[string]alert.Device{}
		}
		return nil
	}
	if state.kind != stateActive || state.iface != p.owner.iface || !wdLegacyCurrent(p.source, now.Unix()) {
		return nil
	}
	if checkOnlineParent(m4DevicesJSON) != nil || p.source.Size() > m4DevicesLimit {
		return nil
	}
	b, err := runfs.ReadRegularTail(m4DevicesJSON, p.source, m4DevicesLimit)
	var clients map[string]alert.Device
	if err != nil || json.Unmarshal(b, &clients) != nil || clients == nil || len(clients) != len(p.seen) {
		return nil
	}
	ports := p.owner.ports.Load()
	if ports != nil && len(ports.peers) > 0 && !p.owner.portsCurrent(ports) {
		return nil
	}
	for mac, d := range clients {
		if !isValidClientMAC(mac) || d.MAC != mac || d.Iface != p.owner.iface && !p.ports.samePeer(d.Iface, ports) || p.seen[mac] != d.LastSeen || d.LastSeen <= 0 || d.LastSeen > now.Unix()+5 {
			return nil
		}
		if !wdRealClient(mac) || d.Sim || (d.Online != nil && !*d.Online) {
			delete(clients, mac)
			continue
		}
		// A stale row while an eviction or refresh is pending is not evidence
		// of a disconnect. Wait for the writer to remove it or renew it.
		if (d.Status != "allowed" && d.Status != "blocked") || d.LastSeen < now.Unix()-onlineWindowSec {
			return nil
		}
	}
	m4WriteMu.Lock()
	current = p.currentLocked() && p.owner.ports.Load() == ports && seenFileEqual(alertLatest.source, p.source)
	m4WriteMu.Unlock()
	if !current || !wdTableCurrent(m4DevicesJSON, p.source) {
		return nil
	}
	return clients
}

type alertPresence struct {
	// 零值代表仍在线，非零表示第二份可信快照可确认离线的最早时刻。
	departure map[string]time.Time
	// 启动时已有设备的静默资格随 MAC 保留，直到登记成功或确认离线。
	startup map[string]bool
}

func (a *alertPresence) observe(now time.Time, clients map[string]alert.Device) (alert.DeviceEvent, time.Time) {
	e := alert.DeviceEvent{Devices: clients, Baseline: a.departure == nil}
	var next time.Time
	if clients == nil {
		// Invalid snapshots break continuity. Never confirm an old departure
		// through a read failure, nor schedule a retry loop on a broken file.
		for mac := range a.departure {
			a.departure[mac] = time.Time{}
		}
		return e, next
	}
	if e.Baseline {
		a.departure = make(map[string]time.Time)
		a.startup = make(map[string]bool, len(clients))
	}
	e.Startup = a.startup
	for mac := range clients {
		if e.Baseline {
			a.startup[mac] = true
		} else if _, exists := a.departure[mac]; !exists {
			if e.Joined == nil {
				e.Joined = make(map[string]bool)
			}
			e.Joined[mac] = true
		}
		a.departure[mac] = time.Time{}
	}
	for mac, deadline := range a.departure {
		if _, ok := clients[mac]; ok {
			continue
		}
		if deadline.IsZero() {
			deadline = now.Add(alertLeaveGrace)
			a.departure[mac] = deadline
		}
		if !now.Before(deadline) {
			delete(a.departure, mac)
			delete(a.startup, mac)
			e.Left = true
		} else if next.IsZero() || next.After(deadline) {
			next = deadline
		}
	}
	return e, next
}

func alertScanLoop() {
	cfg := alert.NewConfig(hncDir)
	cfg.Done = stopCh
	runAlertLoop(cfg, alertWake, readAlertDevices)
}

func runAlertLoop(cfg alert.Config, wake <-chan bool, read func(time.Time) map[string]alert.Device) {
	periodic := time.NewTimer(30 * time.Second)
	defer periodic.Stop()
	var presence alertPresence
	// One interruptible timer covers both bursts and confirmation checks.
	device := time.NewTimer(0)
	device.Stop()
	defer device.Stop()
	var due time.Time
	retrying := false
	for {
		traffic := false
		select {
		case <-cfg.Done:
			return
		case empty := <-wake:
			if empty && presence.departure == nil {
				presence.departure = make(map[string]time.Time)
			}
			retrying = false
			// A bounded coalescing window cannot starve on an event storm.
			until := time.Now().Add(alertMergeWindow)
			if due.IsZero() || due.After(until) {
				due = until
				device.Reset(time.Until(due))
			}
			continue
		case <-periodic.C:
			periodic.Reset(alertScanEvery)
			retrying = false
			traffic = true
		case <-device.C:
		}
		device.Stop()
		if stopped(cfg.Done) {
			return
		}
		now := time.Now()
		event, next := presence.observe(now, read(now))
		failed := event.Devices == nil
		if !failed && !stopped(cfg.Done) {
			n, err := alert.ScanDevices(cfg, event)
			logAlertScan(n, err)
			failed = err != nil
		}
		// A replacement may race the read without changing membership. Allow
		// one retry per wake, then wait for the next change or periodic scan.
		if failed && !retrying {
			retrying = true
			retry := time.Now().Add(3 * time.Second)
			if next.IsZero() || next.After(retry) {
				next = retry
			}
		}
		due = next
		if !next.IsZero() {
			device.Reset(time.Until(next))
		}
		if traffic && !stopped(cfg.Done) {
			logAlertScan(alert.RunTraffic(cfg))
		}
	}
}

func stopped(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func logAlertScan(n int, err error) {
	if err != nil {
		logf("alert scan error: %v", err)
	} else if n > 0 {
		logf("alert scan: emitted %d new alert(s)", n)
	}
}
