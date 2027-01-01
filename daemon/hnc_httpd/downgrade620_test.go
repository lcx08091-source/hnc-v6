package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"hnc.io/dpid/notify"
)

// 可复用的回退底包不能因预发布版引入通知而丢失。故障注入只作用于
// 临时目录，真实 exchange 与两个历史包的联动见 test/fixtures/downgrade620.py。
func TestDowngrade620(t *testing.T) {
	oldVersion := versionCode
	versionCode = "6029301"
	t.Cleanup(func() { versionCode = oldVersion })
	for _, mode := range []string{"guard", "exchange", "no-prev", "stable"} {
		t.Run(mode, func(t *testing.T) {
			f := newRollbackSnapshot(t) // 已在执行限速时段，手动值 10/5，当前值 2。
			home := f.dir
			mark := func(root, vc string) {
				writeFileT(t, filepath.Join(root, "module.prop"), "id=hotspot_net_ctl\nversionCode="+vc+"\n")
				writeFileT(t, filepath.Join(root, ".hnc-snapshot"), "hnc-snapshot-v1\n")
			}
			writeFileT(t, filepath.Join(home, "module.prop"), "id=hotspot_net_ctl\nversionCode="+versionCode+"\n")
			writeFileT(t, filepath.Join(home, "data/runtime_version"), versionCode+"\n")
			b, err := json.Marshal(notify.Defaults())
			if err != nil {
				t.Fatal(err)
			}
			writeFileT(t, filepath.Join(home, "data/notifications.json"), string(b))
			prev := filepath.Join(home, ".prev")
			old := "6029103"
			if mode == "stable" {
				old = "6020000"
			}
			mark(prev, old)
			writeFileT(t, filepath.Join(prev, "version"), old+"\n")
			writeFileT(t, filepath.Join(prev, "config.version"), "1\n")
			previous, err := os.Lstat(prev)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "no-prev" {
				if err := os.Rename(prev, filepath.Join(home, "saved")); err != nil {
					t.Fatal(err)
				}
			}
			stage := filepath.Join(home, stage620())
			if err := os.Mkdir(stage, 0700); err != nil {
				t.Fatal(err)
			}
			mark(stage, versionCode)
			guard := func(string) error {
				if mode == "guard" {
					return syscall.EBUSY
				}
				return nil
			}
			swap := func(dir, name string) error {
				if mode != "exchange" || dir != home || name != stage620() {
					t.Fatal("意外替换快照")
				}
				return syscall.EPERM
			}
			err = prepareSnapshot620(home, guard, swap)
			want := map[string]error{"guard": syscall.EBUSY, "exchange": syscall.EPERM}[mode]
			if !errors.Is(err, want) {
				t.Fatalf("got %v want %v", err, want)
			}
			if mode == "no-prev" {
				stage = prev
			} else if now, err := os.Lstat(prev); err != nil || !os.SameFile(previous, now) {
				t.Fatal("意外改动旧快照", err)
			}
			if mode == "stable" {
				if _, err := os.Stat(filepath.Join(stage, "data_cfg")); !os.IsNotExist(err) {
					t.Fatal("已有稳定底包，仍制作第二份快照")
				}
				return
			}
			files, err := readRollbackConfig(home, filepath.Join(stage, "data_cfg"))
			if err != nil || files["notifications.json"] != nil || files["remote_tokens.json"] != nil ||
				bytes.Contains(files["rules.json"], []byte("saved-secret")) {
				t.Fatal("配置投影错误", err)
			}
			var r struct {
				Devices map[string]struct {
					Down float64 `json:"down_mbps"`
					Up   float64 `json:"up_mbps"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(files["rules.json"], &r); err != nil || r.Devices[tMAC].Down != 10 || r.Devices[tMAC].Up != 5 {
				t.Fatal("快照不是手动限速", err, r)
			}
			live, _, ok := readObserved(home)
			if !ok || live[tMAC].DownKbit != 2000 || !exact620(filepath.Join(home, "data/notifications.json"), string(b)) {
				t.Fatal("改写了运行中的时段或通知")
			}
		})
	}
}

// 只开放已验证的预发布走廊。6.2.0 的旧底包可能已有升级前保留的通知。
func TestPrepare620VersionCorridor(t *testing.T) {
	old := versionCode
	t.Cleanup(func() { versionCode = old })
	for _, vc := range []string{"6029304", "6049302", "6020000", "6039301", "6050000"} {
		t.Run(vc, func(t *testing.T) {
			versionCode = vc
			f := newRollbackSnapshot(t)
			home := f.dir
			prev := filepath.Join(home, ".prev")
			for _, part := range []string{"bin", "daemon", "webroot"} {
				if err := os.MkdirAll(filepath.Join(home, part), 0700); err != nil {
					t.Fatal(err)
				}
			}
			b, err := json.Marshal(notify.Defaults())
			if err != nil {
				t.Fatal(err)
			}
			writeFileT(t, filepath.Join(home, "data/notifications.json"), string(b))
			writeFileT(t, filepath.Join(home, "module.prop"), "id=hotspot_net_ctl\nversionCode="+vc+"\n")
			writeFileT(t, filepath.Join(home, "data/runtime_version"), vc+"\n")
			writeFileT(t, filepath.Join(prev, "module.prop"), "id=hotspot_net_ctl\nversionCode=6020000\n")
			writeFileT(t, filepath.Join(prev, ".hnc-snapshot"), "hnc-snapshot-v1\n")
			writeFileT(t, filepath.Join(prev, "version"), "6020000\n")
			writeFileT(t, filepath.Join(prev, "config.version"), "1\n")
			files, err := rollbackSnapshotFiles(home)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(filepath.Join(prev, "data_cfg")); err != nil {
				t.Fatal(err)
			}
			if err := writeRollbackConfig(prev, files); err != nil {
				t.Fatal(err)
			}
			err = prepareSnapshot620(home, guard620, exchange620)
			if want := vc == "6029304" || vc == "6049302"; err == nil || errors.Is(err, errStage620) != want {
				t.Fatalf("版本 %s 需要暂存=%t，返回 %v", vc, want, err)
			}
			if !exact620(filepath.Join(home, "data/notifications.json"), string(b)) {
				t.Fatal("改写了通知原件")
			}
		})
	}
}
