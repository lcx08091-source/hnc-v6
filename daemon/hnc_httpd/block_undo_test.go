//go:build linux || android

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func blockAction(t *testing.T, s *server, op string, p map[string]string, code int) string {
	t.Helper()
	got, r := hnc01PostAction(t, s, op, p)
	if got != code || r.OK != (code == 200) {
		t.Fatalf("%s 期望 %d，收到 %d %+v", op, code, got, r)
	}
	data, _ := json.Marshal(r)
	var reply struct {
		Undo string `json:"undo_token"`
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		t.Fatal(err)
	}
	return reply.Undo
}

func TestDeviceBlockManualUndo(t *testing.T) {
	for _, policy := range []string{"schedule", "quota", "both"} {
		for _, manual := range []bool{false, true} {
			for _, afterTick := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/manual=%t/tick=%t", policy, manual, afterTick), func(t *testing.T) {
					dir := hnc01Env(t)
					fw := installFWLab(t)
					nlVerifyDeviceTableFn = verifyDeviceTable
					writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{},"blacklist":[]}`)
					write := func(rx uint64) {
						writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"192.168.43.17","online":true,"rx_bytes":%d,"tx_bytes":0}}`, hnc01MAC, rx))
					}
					write(0)
					s := newServer(dir)
					s.limitCtl.emitNotify = nil
					mac := map[string]string{"mac": hnc01MAC}
					if manual {
						blockAction(t, s, "bl_add", mac, 200)
					}
					if policy != "schedule" {
						blockAction(t, s, "quota_set", map[string]string{"mac": hnc01MAC, "daily_gb": "1", "action": "block"}, 200)
					}
					if policy != "quota" {
						blockAction(t, s, "schedule_set", map[string]string{"mac": hnc01MAC, "windows": `[{"start":"21:30","end":"06:45","block":true}]`}, 200)
					}
					mono := fakeMono(t)
					startMono := *mono
					s.limitCtl.tick(at(28, 21, 29))
					if policy != "schedule" {
						write(1 << 30)
					}
					*mono += time.Minute
					s.limitCtl.tick(at(28, 21, 30))
					check := func(blocked, base, active bool) {
						t.Helper()
						code, p := s.buildDevicesPayload()
						b, err := json.Marshal(p)
						var snap struct {
							Devices []struct {
								Status    string
								Effective map[string]any
							}
						}
						if code != 200 || err != nil || json.Unmarshal(b, &snap) != nil || len(snap.Devices) != 1 {
							t.Fatalf("设备不可读 %s", b)
						}
						row := snap.Devices[0]
						if (row.Status == "blocked") != blocked || row.Effective["manual_blocked"] != base ||
							row.Effective["schedule_blocked"] != (active && policy != "quota") ||
							row.Effective["quota_blocked"] != (active && policy != "schedule") {
							t.Fatalf("期望封锁 %v，手动值 %v，读到 %+v", blocked, base, row)
						}
					}
					check(true, manual, true)
					token := blockAction(t, s, "bl_del", mac, 200)
					if (token != "") != manual {
						t.Fatalf("仅改变手动封锁时才允许恢复，token=%q", token)
					}
					check(false, false, true)
					if afterTick {
						*mono += time.Second
						s.limitCtl.tick(at(28, 21, 30).Add(time.Second))
						check(true, false, true)
					}
					if manual {
						undo := map[string]string{"mac": hnc01MAC, "undo_token": token}
						if blockAction(t, s, "bl_add", undo, 200) != "" {
							t.Fatal("撤销不应再产生新凭据")
						}
						check(true, true, true)
						blockAction(t, s, "bl_add", undo, 409)
					}
					s = newServer(dir)
					s.limitCtl.emitNotify = nil
					*mono = startMono + at(29, 6, 45).Sub(at(28, 21, 29))
					s.limitCtl.tick(at(29, 6, 45))
					check(manual, manual, false)
					stored, err := storedBlacklistIntent(dir, hnc01MAC)
					marked := strings.Contains(fw.tables["iptables filter"], "--mac-source "+hnc01MAC)
					if err != nil || stored != manual || marked != manual {
						t.Fatalf("次日重启后规则=%v，封锁表=%v，期望 %v，错误 %v", stored, marked, manual, err)
					}
				})
			}
		}
	}
}

func TestDeviceBlockUndoScope(t *testing.T) {
	dir := hnc01Env(t)
	installFWLab(t)
	nlVerifyDeviceTableFn = verifyDeviceTable
	writeFileT(t, filepath.Join(dir, "data/rules.json"), `{"devices":{},"blacklist":[]}`)
	s := newServer(dir)
	mac := map[string]string{"mac": hnc01MAC}
	token := blockAction(t, s, "bl_add", mac, 200)
	if token == "" {
		t.Fatal("未返回手动封锁撤销凭据")
	}
	undo := map[string]string{"mac": hnc01MAC, "undo_token": token}
	blockAction(t, s, "bl_add", undo, 409)
	blockAction(t, s, "bl_del", map[string]string{"mac": filterMAC, "undo_token": token}, 409)
	if blockAction(t, s, "bl_add", mac, 200) != "" {
		t.Fatal("重复封锁不应创造可撤回的历史")
	}
	blockAction(t, s, "bl_del", undo, 409)
	if got, err := storedBlacklistIntent(dir, hnc01MAC); err != nil || !got {
		t.Fatalf("误删后续手动封锁 %v %v", got, err)
	}
	undo["undo_token"] = blockAction(t, s, "bl_del", mac, 200)
	s.limitCtl.ReloadPoliciesFromDisk(true)
	blockAction(t, s, "bl_add", undo, 409)
	if got, err := storedBlacklistIntent(dir, hnc01MAC); err != nil || got {
		t.Fatalf("替换规则后旧撤销仍能写入 %v %v", got, err)
	}
}

func TestConnectionBlockUndoOwner(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	const host = "updates.cdn-apple.com"
	p := map[string]string{"mac": filterMAC, "kind": "domain", "value": host}
	post := func(action string, code int) {
		t.Helper()
		w := doV6JSONReq(t, mux, "POST", "/api/v6/update_leash", fmt.Sprintf(`{"action":"%s","mac":"%s","dst_host":"%s","session_key":"%s|%s"}`, action, filterMAC, host, filterMAC, host))
		if w.Code != code {
			t.Fatalf("%s 期望 %d，收到 %d %s", action, code, w.Code, w.Body.String())
		}
	}
	post("pause_update", 200)
	initial := readConnBlocks(dir).Items
	if len(initial) != 1 || initial[0].Owner != ownerLeash {
		t.Fatal(initial)
	}
	p["expected_owner"] = ownerLeash
	token := blockAction(t, s, "conn_block_del", p, 200)
	if token == "" || len(readConnBlocks(dir).Items) != 0 {
		t.Fatal("解除后缺失撤销凭据或旧规则残留")
	}
	undo := maps.Clone(p)
	delete(undo, "expected_owner")
	undo["undo_token"] = token
	mismatch := maps.Clone(undo)
	mismatch["value"] = "swcdn.apple.com"
	blockAction(t, s, "conn_block_add", mismatch, 409)
	if blockAction(t, s, "conn_block_add", undo, 200) != "" {
		t.Fatal("撤销不应再产生新凭据")
	}
	if got := readConnBlocks(dir).Items; !slices.Equal(got, initial) {
		t.Fatalf("归属未恢复 %+v", got)
	}
	blockAction(t, s, "conn_block_add", undo, 409)
	s.v6State().leash.ReloadFromDisk()
	post("resume_update", 200)
	if got := readConnBlocks(dir).Items; len(got) != 0 {
		t.Fatalf("重载后未能解除暂停 %+v", got)
	}

	post("pause_update", 200)
	undo["undo_token"] = blockAction(t, s, "conn_block_del", p, 200)
	manual := maps.Clone(p)
	delete(manual, "expected_owner")
	manual["label"] = initial[0].Label
	blockAction(t, s, "conn_block_add", manual, 200)
	blockAction(t, s, "conn_block_add", undo, 409)
	blockAction(t, s, "conn_block_del", p, 409)
	s.v6State().leash.ReloadFromDisk()
	post("resume_update", 409)
	if got := readConnBlocks(dir).Items; len(got) != 1 || got[0].Owner != "" {
		t.Fatalf("同名手动项被认领或误删 %+v", got)
	}
}

func TestConnectionBlockUndoScope(t *testing.T) {
	dir, s := filterEnv(t)
	filterStubConn(t, dir)
	p := map[string]string{"mac": filterMAC, "kind": "domain", "value": "manual.example"}
	token := blockAction(t, s, "conn_block_add", p, 200)
	if token == "" {
		t.Fatal("缺少新增凭据")
	}
	undo := maps.Clone(p)
	undo["undo_token"] = token
	blockAction(t, s, "conn_block_del", undo, 200)
	blockAction(t, s, "conn_block_del", undo, 409)
	token = blockAction(t, s, "conn_block_add", p, 200)
	if blockAction(t, s, "conn_block_add", p, 200) != "" {
		t.Fatal("重复添加不应创造可撤回的历史")
	}
	undo["undo_token"] = token
	blockAction(t, s, "conn_block_del", undo, 409)
	if got := readConnBlocks(dir).Items; len(got) != 1 || got[0].Owner != "" {
		t.Fatal(got)
	}

	undo["undo_token"] = blockAction(t, s, "conn_block_del", p, 200)
	path := connBlocksPath(dir)
	filterWrite(t, path+".new", filterRead(t, path))
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
	blockAction(t, s, "conn_block_add", undo, 409)
	if got := readConnBlocks(dir).Items; len(got) != 0 {
		t.Fatalf("同内容文件替换后仍可撤销 %+v", got)
	}
}

func TestConnectionBlockUndoLeakguard(t *testing.T) {
	s, mux, dir := newV6TestMux(t)
	t.Cleanup(s.dnsTK().Shutdown)
	filterStubConn(t, dir)
	const host = "filter-guard.evil.example"
	resp := doV6JSONReq(t, mux, "POST", "/api/leakguard/block-domain", fmt.Sprintf(`{"action":"block","mac":"%s","dst_host":"%s"}`, filterMAC, host))
	initial := readConnBlocks(dir).Items
	if resp.Code != 200 || len(initial) != 1 || initial[0].Owner != ownerLeak || initial[0].OwnerID == "" {
		t.Fatalf("防护未保存 %d %s %+v", resp.Code, resp.Body.String(), initial)
	}
	p := map[string]string{"mac": filterMAC, "kind": "domain", "value": host}
	guarded := maps.Clone(p)
	guarded["expected_absent"] = "true"
	blockAction(t, s, "conn_block_add", guarded, 409)
	guarded = maps.Clone(p)
	guarded["expected_owner"] = ownerLeak
	guarded["expected_owner_id"] = "other"
	blockAction(t, s, "conn_block_del", guarded, 409)
	guarded["expected_owner_id"] = initial[0].OwnerID
	p["undo_token"] = blockAction(t, s, "conn_block_del", guarded, 200)
	blockAction(t, s, "conn_block_add", p, 200)
	if got := readConnBlocks(dir).Items; !slices.Equal(got, initial) {
		t.Fatalf("防护 ID 未恢复 %+v", got)
	}
	resp = doV6JSONReq(t, mux, "POST", "/api/leakguard/undo-block", "{}")
	if got := readConnBlocks(dir).Items; resp.Code != 200 || len(got) != 0 {
		t.Fatalf("防护入口无法解除 %d %s %+v", resp.Code, resp.Body.String(), got)
	}
}

func TestDeviceBlockUncertainBaseline(t *testing.T) {
	f := newFixture(t)
	read := func(status string, available bool) any {
		row := map[string]any{"mac": tMAC, "status": status}
		f.c.annotateDevices([]map[string]any{row}, available)
		return row["effective"].(map[string]any)["manual_blocked"]
	}
	if read("unknown", true) != nil || read("blocked", false) != nil || read("allowed", true) != false {
		t.Fatal("不能根据未知或不可读的状态推断手动封锁")
	}
	f.c.st.Devices[tMAC] = &ctlDevState{Adopted: true, Applying: &limitRule{Blocked: true}}
	if err := f.c.saveStateLocked(at(28, 21, 29), true); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	if read("blocked", true) != nil || read("allowed", true) != nil {
		t.Fatal("中断的策略在重启后被当成了手动值")
	}
}
