package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func newRollbackSnapshot(t *testing.T) *ctlFixture {
	t.Helper()
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "已进入时段")
	path := filepath.Join(f.dir, "data", "rules.json")
	var root map[string]any
	if err := readJSONInto(path, &root); err != nil {
		t.Fatal(err)
	}
	root["hotspot_pass"] = "saved-secret"
	if err := writeJSONAtomic(path, root); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(f.dir, "data", "remote_tokens.json"), `{"token":"runtime-token"}`)
	writeFileT(t, filepath.Join(f.dir, "data", "app_limits.json"), `{"items":[{"mac":"aa:bb:cc:dd:ee:01","app_id":"video","down_mbps":1.25}]}`)
	tmp := filepath.Join(f.dir, ".prev.tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	if err := rollbackConfig(f.dir, "snapshot"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(f.dir, ".prev")); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestBackupRollbackManualProjectionAndUsage(t *testing.T) {
	f := newRollbackSnapshot(t)
	dir := filepath.Join(f.dir, ".prev", "data_cfg")
	for _, n := range []string{"remote_tokens.json", "limit_ctl_state.json", "devices.json", "app_limits.flat"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("运行态文件进入快照 %s", n)
		}
	}
	raw, mode, err := readBackupRegular(filepath.Join(dir, "rules.json"), v6BackupMaxSingleFile)
	if err != nil || mode != 0600 || bytes.Contains(raw, []byte("saved-secret")) {
		t.Fatalf("权限或脱敏失败 %v %v", mode, err)
	}
	got, _, _ := readObserved(f.dir)
	if got[tMAC].DownKbit != 2000 {
		t.Fatal("备份改动了正在生效的时段")
	}
	f.c.st.Devices[tMAC].Usage.MonthBytes = 123450
	f.c.st.Devices[tMAC].Usage.HistDay = 9876
	if err := f.c.saveStateLocked(at(28, 22, 2), true); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, filepath.Join(f.dir, "data", "rules.json"), `{"devices":{},"blacklist":[],"hotspot_pass":"live-secret"}`)
	writeFileT(t, filepath.Join(f.dir, "data", "app_limits.flat"), "stale")
	for i := 0; i < 2; i++ {
		if err := rollbackConfig(f.dir, "restore"); err != nil {
			t.Fatal(err)
		}
		got, _, ok := readObserved(f.dir)
		if !ok || got[tMAC] != (limitRule{DownKbit: 10000, UpKbit: 5000}) {
			t.Fatalf("错误恢复了临时时段 %+v", got)
		}
		data, err := os.ReadFile(filepath.Join(f.dir, "data", "rules.json"))
		if err != nil || !bytes.Contains(data, []byte("live-secret")) {
			t.Fatalf("当前口令丢失 %v", err)
		}
		flat, err := os.ReadFile(filepath.Join(f.dir, "data", "app_limits.flat"))
		if err != nil || !bytes.Contains(flat, []byte("video")) {
			t.Fatalf("flat 失配 %v", err)
		}
		f.newCtl()
		s := f.c.st.Devices[tMAC]
		if s == nil || s.Adopted || s.Usage.MonthBytes != 123450 || s.Usage.HistDay != 9876 {
			t.Fatalf("本机用量或基线丢失 %+v", s)
		}
	}
}

func TestBackupRollbackFaultsDoNotWrite(t *testing.T) {
	for _, mode := range []string{"digest", "missing", "extra", "symlink", "parent", "target", "empty", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f := newRollbackSnapshot(t)
			dir := filepath.Join(f.dir, ".prev", "data_cfg")
			live := filepath.Join(f.dir, "data", "rules.json")
			original, err := os.ReadFile(live)
			if err != nil {
				t.Fatal(err)
			}
			cmd := "restore"
			switch mode {
			case "digest":
				writeFileT(t, filepath.Join(dir, "rules.json"), `{"devices":{}}`)
			case "missing":
				err = os.Remove(filepath.Join(dir, rollbackManifest))
			case "extra":
				writeFileT(t, filepath.Join(dir, "remote_tokens.json"), `{}`)
			case "symlink":
				err = os.Remove(filepath.Join(dir, "rules.json"))
				if err == nil {
					err = os.Symlink(live, filepath.Join(dir, "rules.json"))
				}
			case "parent":
				root := filepath.Dir(dir)
				err = os.Rename(root, root+".old")
				if err == nil {
					err = os.Symlink(root+".old", root)
				}
			case "target":
				ap := filepath.Join(f.dir, "data", "app_limits.flat")
				err = os.Symlink(live, ap)
			case "empty":
				err = os.Rename(dir, dir+".old")
				if err == nil {
					err = os.Mkdir(dir, 0700)
				}
			case "unknown":
				cmd = "../"
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := rollbackConfig(f.dir, cmd); err == nil {
				t.Fatal("危险回滚操作未被拒绝")
			}
			after, err := os.ReadFile(live)
			if err != nil || !bytes.Equal(original, after) {
				t.Fatalf("原配置已改变 %v", err)
			}
		})
	}
}

func TestBackupRollbackLegacyWithoutRules(t *testing.T) {
	for _, other := range []bool{false, true} {
		f := newFixture(t)
		root := filepath.Join(f.dir, ".prev.tmp")
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		rules := filepath.Join(f.dir, "data", "rules.json")
		if err := os.Remove(rules); err != nil {
			t.Fatal(err)
		}
		names := filepath.Join(f.dir, "data", "device_names.json")
		if other {
			writeFileT(t, names, `{"aa:bb:cc:dd:ee:01":"old name"}`)
		}
		if err := rollbackConfig(f.dir, "snapshot"); err != nil {
			t.Fatalf("旧安装没有 rules 文件，其他配置=%t: %v", other, err)
		}
		if _, err := os.Lstat(filepath.Join(root, "data_cfg", "rules.json")); !os.IsNotExist(err) {
			t.Fatal("不得为旧安装生成虚假默认规则")
		}
		if err := os.Rename(root, filepath.Join(f.dir, ".prev")); err != nil {
			t.Fatal(err)
		}
		const live = `{"devices":{},"after_install":true}`
		writeFileT(t, rules, live)
		if other {
			writeFileT(t, names, `{}`)
		}
		if err := rollbackConfig(f.dir, "restore"); err != nil {
			t.Fatal(err)
		}
		if raw, err := os.ReadFile(rules); err != nil || string(raw) != live {
			t.Fatalf("覆盖升级后才存在的规则 %s %v", raw, err)
		}
		if other {
			if raw, err := os.ReadFile(names); err != nil || !bytes.Contains(raw, []byte("old name")) {
				t.Fatalf("未恢复旧版其他配置 %s %v", raw, err)
			}
		}
	}
}
