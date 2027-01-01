package main

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
	"hnc.io/dpid/safeexec"
)

type m4StatsOwner struct {
	ip    string
	index int
}

// 仅设备写者维护。脚本在后台串行执行，完成后由已有节拍收取结果。
type m4StatsHint struct {
	flat     []byte
	primary  int
	peers    map[int]string
	owners   map[string]m4StatsOwner
	v6       map[netip.Addr]string
	pending  bool
	attempts int
	next     time.Time
	done     <-chan error
}

func (h *m4StatsHint) request() {
	h.pending = true
	h.attempts = 0
}

// 三列名册已按 MAC 排序。只补新增或迁移的归属，纯离线由原采样流程结转。
func (h *m4StatsHint) published(r *m4GoRunner, flat []byte) {
	idx := r.alertSyncIndex.Load()
	if m4DevicesFlat == "" || idx <= 0 || idx != r.atomicIfIdx.Load() {
		return
	}
	var peers map[int]string
	if p := r.ports.Load(); p != nil {
		peers = p.peers
	}
	if int(idx) == h.primary && bytes.Equal(flat, h.flat) && maps.Equal(peers, h.peers) {
		return
	}
	h.primary, h.peers, h.flat = int(idx), peers, flat
	ports := map[string]int{r.iface: h.primary}
	for index, name := range peers {
		ports[name] = index
	}
	owners := make(map[string]m4StatsOwner)
	for line := range strings.Lines(string(flat)) {
		mac, rest, _ := strings.Cut(line, "\t")
		ip, name, _ := strings.Cut(strings.TrimSuffix(rest, "\n"), "\t")
		if !wdRealClient(mac) || ip == "" || ports[name] == 0 {
			continue
		}
		owner := m4StatsOwner{ip, ports[name]}
		owners[mac] = owner
		if h.owners[mac] != owner {
			h.request()
		}
	}
	for addr, mac := range h.v6 {
		if h.owners[mac] != owners[mac] {
			delete(h.v6, addr)
		}
	}
	h.owners = owners
	if len(owners) == 0 {
		h.pending = false
	}
}

// 临时 IPv6 地址不在 flat 中。只用新地址唤醒一次，脚本自行复核当前邻居。
func (h *m4StatsHint) neighbor(e neigh.Entry) {
	addr, ok := netip.AddrFromSlice(e.IP)
	if !ok || !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() || e.IfIndex <= 0 {
		return
	}
	prev := h.v6[addr]
	if e.Deleted || e.State&neigh.NUDFailed != 0 {
		if h.owners[prev].index == e.IfIndex && (e.MAC == "" || e.MAC == prev) {
			delete(h.v6, addr)
		}
		return
	}
	if !e.Usable() || prev == e.MAC || h.owners[e.MAC].index != e.IfIndex || len(h.v6) >= devscan.MaxDevices*8 {
		return
	}
	if h.v6 == nil {
		h.v6 = make(map[netip.Addr]string)
	}
	h.v6[addr] = e.MAC
	h.request()
}

// 只有最后一次增补成功，且接口仍然有效，才通知写者检查首次读数。
func (h *m4StatsHint) tick(r *m4GoRunner, now time.Time) bool {
	if h.done != nil {
		select {
		case err := <-h.done:
			h.done = nil
			if err == nil && !h.pending {
				return len(h.owners) > 0 && int(r.alertSyncIndex.Load()) == h.primary && r.stopCtx.Err() == nil
			}
			if err != nil && !h.pending && !errors.Is(err, errM4StaleGen) && len(h.owners) > 0 {
				if h.attempts >= 3 {
					logf("m4_owner: 统计规则补装失败，等待例行采样: %v", err)
				} else {
					h.next = now.Add(time.Second << (h.attempts - 1))
					h.pending = true
				}
			}
		default:
			return false
		}
	}
	if !h.pending || now.Before(h.next) || r.stopCtx == nil || r.stopCtx.Err() != nil || int(r.alertSyncIndex.Load()) != h.primary {
		return false
	}
	h.pending = false
	h.attempts++
	h.next = now.Add(time.Second)
	done := make(chan error, 1)
	h.done = done
	idx := h.primary
	go func() { done <- r.ensureStatsOnline(idx) }()
	return false
}

func (r *m4GoRunner) ensureStatsOnline(idx int) error {
	if info, err := os.Lstat(iptablesMgrPath); err != nil || !info.Mode().IsRegular() {
		return errM4StaleGen
	}
	if state := readState(); state.kind != stateActive || state.iface != r.iface {
		return errM4StaleGen
	}
	if p := r.ports.Load(); p != nil {
		if !r.portsCurrent(p) {
			return errM4StaleGen
		}
	} else if current, err := r.ifIndexFn(r.iface); err != nil || current != idx {
		return errM4StaleGen
	}
	m4WriteMu.Lock()
	current := r.writeGen == m4CurrentWriteGen && idx == int(r.atomicIfIdx.Load()) && idx == int(r.alertSyncIndex.Load()) && r.currentFilesLocked()
	m4WriteMu.Unlock()
	if !current {
		return errM4StaleGen
	}
	ctx, cancel := context.WithTimeout(r.stopCtx, auxScriptTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, resolveM4ShellPath(), iptablesMgrPath, "ensure_stats_online", "add_only")
	safeexec.Harden(cmd, 500*time.Millisecond)
	return cmd.Run()
}
