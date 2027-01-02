package main

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func connBlockReceipt(rc int, out string, ips, dns []string) (bool, bool) {
	f := parseFilterReceipt(out, "CONN_BLOCK")
	if len(ips) == 0 && len(dns) == 0 {
		return rc == 0 && len(f) == 1 && f["CONN_BLOCK"] == "off", false
	}
	pending := f["global"] == "pending"
	fields := 2
	if len(dns) > 0 {
		fields += 2
	}
	if pending {
		fields++
	}
	if len(f) != fields || f["CONN_BLOCK"] != "on" {
		return false, false
	}
	numIP, numDNS, v4, hasGlobal := 0, 0, 0, false
	for _, line := range ips {
		mac, ip, _ := strings.Cut(line, " ")
		if mac == allHotspotMAC {
			hasGlobal = true
			if pending {
				continue
			}
		}
		numIP++
		if !strings.Contains(ip, ":") {
			v4++
		}
	}
	for _, line := range dns {
		if strings.HasPrefix(line, allHotspotMAC+" ") {
			hasGlobal = true
			if pending {
				continue
			}
		}
		numDNS++
	}
	n := f.number("rules")
	if pending && !hasGlobal || n < v4 || n > numIP || rc == 0 && n != numIP {
		return false, false
	}
	if len(dns) > 0 {
		got, layer := f.number("dns"), f["dns_layer"]
		if layer != "0" && layer != "1" || got != numDNS && !(rc == 8 && got == 0 && layer == "0") ||
			rc == 0 && numDNS > 0 && layer != "1" {
			return false, false
		}
	}
	return true, pending
}

const maxConnExpansionBytes = 8 << 20

func connFlatBytes(path string) ([]byte, error) {
	b, _, err := readBackupRegular(path, maxConnExpansionBytes)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

func connFileFail(err error) actionResp {
	return filterResult("sync failed", 1, err.Error(), false, false).withStep("firewall", actionStepSkipped)
}

// force 仅对明确的手动重同步生效；后台任务使用相同快照比较、退避与读回逻辑。
// 不持有跨进程 JSON 锁运行脚本，执行前后对两份源文件与两份派生文件分别核验。
func (s *server) syncConnFilters(x connSources, prev filterSync, force bool) actionResp {
	dir := s.hncDir
	now := time.Now()
	f, controlAt, err := s.connTargetsAt(x, now)
	s.syncUpdateLeashBlocks(f, err)
	if err != nil {
		return connFileFail(err)
	}
	if err := backupDirCheck(filepath.Join(dir, "run"), false); err != nil {
		return connFileFail(err)
	}
	ips, waitClient := s.expandConnBlockTargets(f)
	dns := expandConnBlockDomains(f)
	flat, dnsFlat := []byte(joinLines(ips)), []byte(joinLines(dns))
	if len(flat) > maxConnExpansionBytes || len(dnsFlat) > maxConnExpansionBytes {
		return connFileFail(errors.New("封锁列表超出容量"))
	}
	ipPath, dnsPath := connBlocksFlat(dir), connBlocksDNS(dir)
	old, err := connFlatBytes(ipPath)
	if err != nil {
		return connFileFail(err)
	}
	oldDNS, err := connFlatBytes(dnsPath)
	if err != nil {
		return connFileFail(err)
	}
	if x.blockData == nil && x.appData == nil && (len(old) > 0 || len(oldDNS) > 0) {
		return filterRejected("read failed", "缺少生成现有规则的配置，保留旧封锁")
	}
	same := bytes.Equal(old, flat) && bytes.Equal(oldDNS, dnsFlat)
	iface := readHotspotIfaceName(dir)
	target := filterDigest(flat, dnsFlat, []byte(iface))
	if waitClient {
		target = filterDigest(flat, dnsFlat, []byte(iface), []byte("pending-client"))
	}
	rec := filterSync{ActiveApps: derivedEvidence(f), Iface: iface, HadConfig: x.blockData != nil, HadApps: x.appData != nil, Source: x.digest(), Target: target, State: actionStepUnknown, Attempts: 1}
	held := rec.recordAppTime(dir, x, prev, controlAt)
	rec.RetryDelete = x.retryDelete
	if rec.RetryDelete == "" && prev.Source == rec.Source {
		rec.RetryDelete = prev.RetryDelete
	}
	if prev.Target == target {
		rec.Attempts = min(8, max(0, prev.Attempts)+1)
	}
	if !force && same {
		switch {
		case prev.Target == target && prev.State == actionStepVerified, prev.State == "" && !waitClient && len(flat) == 0 && len(dnsFlat) == 0:
			if prev.State != "" && (prev.Source != rec.Source || !maps.Equal(prev.ActiveApps, rec.ActiveApps) || !maps.Equal(prev.TimeBindings, rec.TimeBindings)) {
				rec.State, rec.Attempts, rec.At = prev.State, 0, prev.At
				if err := rec.store(dir, connSyncFile); err != nil {
					return connFileFail(err)
				}
			}
			return actionResp{OK: true, Status: actionStatusApplied}.withStep("config", actionStepVerified).withStep("firewall", actionStepSkipped)
		case prev.Target == target && prev.cooling(now):
			if prev.State == actionStepPending {
				return filterResult("sync failed", 0, "同步待热点恢复", true, true)
			}
			return filterResult("sync failed", 1, "待重试上次未完成的同步", false, false).withStep("firewall", prev.State)
		}
	}
	if !x.unchanged(dir) {
		s.syncUpdateLeashBlocks(connBlockFile{}, errors.New("封锁策略已变化，请重读"))
		return filterReadbackFailed("封锁策略已变化，请重读", false)
	}
	// 发布前只留下同日、同规则、同归属的旧证据。脚本成功读回后再确认新绑定。
	requested := rec.TimeBindings
	rec.TimeBindings, rec.TimeHeld = held, len(held) > 0
	if err := rec.store(dir, connSyncFile); err != nil {
		return connFileFail(err)
	}
	for _, file := range []struct {
		path      string
		old, data []byte
	}{{dnsPath, oldDNS, dnsFlat}, {ipPath, old, flat}} {
		if file.old == nil || !bytes.Equal(file.old, file.data) {
			if err := writeFileAtomicWithPerm(file.path, file.data, 0600); err != nil {
				return rec.finish(dir, connSyncFile, connFileFail(err))
			}
		}
	}
	sameFiles := func() bool {
		for _, file := range []struct {
			path string
			data []byte
		}{{dnsPath, dnsFlat}, {ipPath, flat}} {
			b, _, err := readBackupRegular(file.path, maxConnExpansionBytes)
			if err != nil || !bytes.Equal(b, file.data) {
				return false
			}
		}
		return true
	}
	if !sameFiles() {
		return rec.finish(dir, connSyncFile, connFileFail(errors.New("封锁列表读回失败")))
	}
	rc, out := runBin(dir, "connblock_sync.sh")
	if !x.unchanged(dir) {
		s.syncUpdateLeashBlocks(connBlockFile{}, errors.New("封锁策略同步期间发生变化"))
		return filterReadbackFailed("封锁策略同步期间发生变化", true)
	}
	valid, pending := connBlockReceipt(rc, out, ips, dns)
	if !sameFiles() || iface != readHotspotIfaceName(dir) {
		valid = false
	}
	r := filterResult("sync failed", rc, out, valid, pending || waitClient)
	if waitClient && valid {
		r.Detail += "，全热点 IP 规则等待真实设备上线"
	}
	if valid && (rc == 0 || rc == 8) {
		triggerOffloadGuardApplyAsync(dir)
	}
	if state := r.stepState("firewall"); state == actionStepVerified || state == actionStepPartial {
		rec.TimeBindings, rec.TimeHeld = requested, false
	}
	return rec.finish(dir, connSyncFile, r)
}

func (s *server) connBlockApplyLocked(force bool) actionResp {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		s.syncUpdateLeashBlocks(connBlockFile{}, err)
		return filterRejected("read failed", err.Error())
	}
	return s.syncConnFilters(x, prev, force)
}

func (s *server) connBlockSyncLocked(force bool) (string, error) {
	r := s.connBlockApplyLocked(force)
	if !r.OK || r.Status == actionStatusPendingSync {
		return r.Detail, errors.New(r.Error + " " + r.Detail)
	}
	return r.Detail, nil
}

func (s *server) connBlockRefresh() {
	// 前台写入已经串行化。后台轮次不排队，也不让 API 在 60 秒脚本后再等待一次。
	if s.draining.Load() || !s.actionMu.TryLock() {
		return
	}
	func() {
		defer s.actionMu.Unlock()
		s.retryEncdns(time.Now())
		connBlockMu.Lock()
		r := s.connBlockApplyLocked(false)
		connBlockMu.Unlock()
		if r.stepState("config") == actionStepVerified && r.stepState("firewall") != actionStepSkipped {
			s.refreshDNSTKBlocklist(time.Now())
		}
	}()
	s.retryClientIsolation(time.Now())
}
