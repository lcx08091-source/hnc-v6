package main

// 控制面使用独立目录和 fakeMergeOps，真读写落在临时文件。
// 专项真实 rulesStore 测试不调用任何网络命令。
import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func merge620(s *server) actionResp {
	return dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew}, false)
}
func unmerge620(s *server, to string) actionResp {
	return dispatchAction(s, "device_unmerge", map[string]string{"from_mac": mmOld, "to_mac": to}, false)
}

func TestMAC620RefusesDifferentTarget(t *testing.T) {
	dir, s, ops := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	before := mmSnapshot(t, dir)
	prior := filterRead(t, rulesFilePath(dir))
	calls := len(ops.calls)
	r := unmerge620(s, "11:22:33:44:55:66")
	if r.OK || len(ops.calls) != calls || !reflect.DeepEqual(before, mmSnapshot(t, dir)) || filterRead(t, rulesFilePath(dir)) != prior {
		t.Fatalf("different target changed unrelated devices: %+v extra=%v", r, ops.calls[calls:])
	}
	if r := unmerge620(s, mmNew); !r.OK {
		t.Fatal("exact target did not restore", r)
	}
}

func TestMAC620RejectsCorruptPreflight(t *testing.T) {
	for _, name := range []string{"mac_aliases.json", "mac_merge_archives.json", "conn_blocks.json", "app_controls.json", "encdns.json", "device_ident_override.json"} {
		t.Run(name, func(t *testing.T) {
			dir, s, ops := mmFixture(t)
			path := filepath.Join(dir, "data", name)
			filterWrite(t, path, "{")
			before := mmSnapshot(t, dir)
			r := merge620(s)
			if r.OK || len(ops.calls) > 0 || !reflect.DeepEqual(before, mmSnapshot(t, dir)) || filterRead(t, path) != "{" {
				t.Fatalf("damaged %s was migrated: %+v calls=%v", name, r, ops.calls)
			}
			if name == "mac_aliases.json" || name == "mac_merge_archives.json" {
				rr := httptest.NewRecorder()
				s.apiMacMerge(rr, httptest.NewRequest("GET", "/api/mac_merge", nil))
				if rr.Code != 503 {
					t.Fatal("bad history shown as empty", rr.Code)
				}
			}
		})
	}
}

func TestMAC620ArchiveBeforeCommit(t *testing.T) {
	dir, s, ops := mmFixture(t)
	p := macMergeArchivesPath(dir)
	outside := filepath.Join(t.TempDir(), "existing")
	filterWrite(t, outside, `{"version":1,"archives":[]}`)
	if err := os.Symlink(outside, p); err != nil {
		t.Fatal(err)
	}
	before := mmSnapshot(t, dir)
	if r := merge620(s); r.OK || len(ops.calls) > 0 || !reflect.DeepEqual(before, mmSnapshot(t, dir)) {
		t.Fatalf("unwritable archive still retired source: %+v", r)
	}
	if st, err := os.Lstat(p); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("archive link lost")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	macMergeFailStep = "mac_aliases"
	if r := merge620(s); r.OK {
		t.Fatal("alias error accepted")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("orphaned uncommitted archive", err)
	}
}

func TestMAC620OfflineRuleAtomicity(t *testing.T) {
	dir, s := filterEnv(t)
	ops := realMergeOps{s}
	var used []string
	for i := 1; i <= 99; i++ {
		used = append(used, fmt.Sprintf(`"aa:bb:03:44:55:%02x":{"mark_id":%d}`, i, i))
	}
	old := `{"devices":{` + strings.Join(used, ",") + `},"blacklist":[]}`
	filterWrite(t, rulesFilePath(dir), old)
	if err := ops.persistOfflineRule(filterMAC, ruleState{limit: true, down: 5000, up: 1234, bl: true}); err == nil || filterRead(t, rulesFilePath(dir)) != old {
		t.Error("mark exhaustion persisted partial blacklist", err)
	}
	filterWrite(t, rulesFilePath(dir), `{"devices":{"aa:bb:cc:00:00:07":{"ip":"192.168.0.77","unknown":7,"limit_enabled":true,"down_mbps":9,"up_mbps":0,"limit_target_up_mbps":1.234,"delay_enabled":false,"delay_ms":17}}}`)
	rulesStore.Invalidate(dir)
	states, err := readRuleStates(dir)
	if err != nil || states[filterMAC].up != 1234 || states[filterMAC].delay {
		t.Errorf("lost requested upload or enabled disabled delay: %+v err=%v", states[filterMAC], err)
	}
	if err := ops.persistOfflineRule(filterMAC, ruleState{limit: true, down: 5000, up: 1234}); err != nil {
		t.Fatal(err)
	}
	d, _, err := rulesStore.GetDeviceMap(dir, filterMAC)
	if err != nil || d["limit_pending_sync"] != true || numOf(d["up_mbps"]) != 1.234 || numOf(d["unknown"]) != 7 || anyToRuleString(d["ip"]) != "" {
		t.Fatalf("offline restore not recoverable %+v %v", d, err)
	}
}

func TestMAC620FilterSyncFailureStillReportsCommittedTarget(t *testing.T) {
	dir, s, _ := mmFixture(t)
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	mmWrite(t, dir, "data/encdns.json", encdnsConf{Policy: "off", Devices: map[string]string{mmOld: "strict"}})
	writeStub(t, dir, "encdns_sync.sh", "echo ENCDNS=unverified;exit 14\n")
	r := merge620(s)
	if !r.OK || r.Status != "partial" || r.stepState("config") != "verified" || loadMACAliases(dir)[mmOld] != mmNew || lastFilterSync(dir, encSyncFile).State != "failed" {
		t.Fatalf("merge failure hidden: %+v", r)
	}
	if got := loadEncdns(dir); got.Devices[mmNew] != "strict" || got.Devices[mmOld] != "" {
		t.Fatal(got)
	}
	writeStub(t, dir, "encdns_sync.sh", "echo ENCDNS=on global=off devices=1 rules=2 string_layer=1\n")
	s.retryEncdns(time.Now())
	if state := lastFilterSync(dir, encSyncFile).State; state != "verified" {
		t.Fatal(state)
	}
	writeStub(t, dir, "encdns_sync.sh", "exit 14\n")
	if r := unmerge620(s, mmNew); !r.OK || r.Status != "partial" || r.stepState("config") != "verified" || lastFilterSync(dir, encSyncFile).State != "failed" {
		t.Fatalf("unmerge failure hidden: %+v", r)
	}
}

func TestMAC620DamagedArchiveKeepsAliasAndOriginal(t *testing.T) {
	dir, s, ops := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	f := loadMacMergeArchives(dir)
	f.Archives[0].FromSnap.ConnBlocks[0].MAC = "11:22:33:44:55:66"
	b, _ := json.Marshal(f)
	filterWrite(t, macMergeArchivesPath(dir), string(b))
	before := mmSnapshot(t, dir)
	calls := len(ops.calls)
	if r := unmerge620(s, mmNew); r.OK || len(ops.calls) != calls || !reflect.DeepEqual(before, mmSnapshot(t, dir)) || filterRead(t, macMergeArchivesPath(dir)) != string(b) {
		t.Fatalf("tampered archive consumed %+v", r)
	}
}

func TestMAC620OfflineWriteFailureRetainsRetry(t *testing.T) {
	dir, s, ops := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	before := filterRead(t, macMergeArchivesPath(dir))
	oldState := filterRead(t, s.limitCtl.statePath())
	ops.failOn["persist_offline_rule "+mmOld] = true
	if r := unmerge620(s, mmNew); r.OK || r.Status != "partial" || r.stepState("config") != "unknown" || loadMACAliases(dir)[mmOld] != mmNew || filterRead(t, macMergeArchivesPath(dir)) != before || filterRead(t, s.limitCtl.statePath()) != oldState {
		t.Fatalf("failed unmerge consumed recovery records %+v", r)
	}
	delete(ops.failOn, "persist_offline_rule "+mmOld)
	if r := unmerge620(s, mmNew); !r.OK || loadMACAliases(dir)[mmOld] != "" {
		t.Fatalf("retry failed %+v", r)
	}
}
func TestMAC620RollbackFailureIsVisible(t *testing.T) {
	_, s, ops := mmFixture(t)
	macMergeFailStep = "device_names"
	ops.failOn["rule_clear "+mmNew] = true
	r := merge620(s)
	if r.OK || r.Status != "partial" || r.stepState("rollback") != "failed" || strings.Contains(r.Detail, "已回滚") {
		t.Fatalf("failed rollback presented as complete %+v", r)
	}
}
func TestMAC620FailedAliasReleaseCannotChargeTwice(t *testing.T) {
	dir, s, _ := mmFixture(t)
	if r := merge620(s); !r.OK {
		t.Fatal(r)
	}
	c := s.limitCtl
	c.mu.Lock()
	c.st.Devices[mmNew].Usage.DayBytes += 700
	before := c.st.Devices[mmNew].Usage.DayBytes
	if err := c.saveStateLocked(time.Now(), true); err != nil {
		t.Fatal(err)
	}
	c.mu.Unlock()
	oldState, oldPol := filterRead(t, c.statePath()), filterRead(t, c.policyPath())
	macMergeFailStep = "unmerge_alias"
	r := unmerge620(s, mmNew)
	if r.OK || r.Status != "partial" || loadMACAliases(dir)[mmOld] != mmNew || filterRead(t, c.statePath()) != oldState || filterRead(t, c.policyPath()) != oldPol {
		t.Fatalf("alias failure did not preserve accounting %+v", r)
	}
	c.mu.Lock()
	actual := c.st.Devices[mmNew].Usage.DayBytes
	c.mu.Unlock()
	if actual != before {
		t.Fatal("usage was deducted before alias commit", actual, before)
	}
	macMergeFailStep = ""
	if r := unmerge620(s, mmNew); !r.OK {
		t.Fatal(r)
	}
	c.mu.Lock()
	actual = c.st.Devices[mmNew].Usage.DayBytes
	c.mu.Unlock()
	if actual != 1<<20+700 {
		t.Fatal("usage not transferred exactly once", actual)
	}
}
func TestMAC620ChainedAliasesRestorePriorOwner(t *testing.T) {
	dir, s, _ := mmFixture(t)
	const old = "aa:aa:aa:aa:aa:02"
	if err := saveMACAliases(dir, map[string]string{old: mmOld}); err != nil {
		t.Fatal(err)
	}
	if r := merge620(s); !r.OK || loadMACAliases(dir)[old] != mmNew {
		t.Fatal(r, loadMACAliases(dir))
	}
	if r := unmerge620(s, mmNew); !r.OK || loadMACAliases(dir)[old] != mmOld {
		t.Fatal("chain was not restored", r, loadMACAliases(dir))
	}
}
