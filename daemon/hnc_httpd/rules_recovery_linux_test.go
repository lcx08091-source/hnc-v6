package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRulesCorruptReadRechecksLockedPath(t *testing.T) {
	d := t.TempDir()
	p := rulesFilePath(d)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, p, "{")
	release, err := acquireCrossProcJSONLock(d)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if _, err := syscall.InotifyAddWatch(fd, p, syscall.IN_CLOSE_NOWRITE); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := (&rulesStoreEngine{}).ReadAll(d); done <- err }()
	end := time.Now().Add(time.Second)
	for {
		var b [512]byte
		n, err := syscall.Read(fd, b[:])
		if n > 0 && err == nil {
			break
		}
		if err != syscall.EAGAIN || time.Now().After(end) {
			t.Fatalf("没有观测到旧规则读取: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	writeFileT(t, p, `{"blacklist":["aa:bb:cc:dd:ee:01"],"devices":{}}`)
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "aa:bb:cc:dd:ee:01") {
		t.Fatalf("获得锁后覆盖了并发修复的规则: %s", b)
	}
}
func TestRulesRestoreValidContainers(t *testing.T) {
	for _, raw := range []string{"null", `{"blacklist":{}}`, `{"devices":false}`} {
		t.Run(raw, func(t *testing.T) {
			d := t.TempDir()
			p := rulesFilePath(d)
			bak := filepath.Join(d, "data", ".json_backups")
			if err := os.MkdirAll(bak, 0700); err != nil {
				t.Fatal(err)
			}
			writeFileT(t, filepath.Join(bak, "rules.json.1.bak"), `{"blacklist":["aa:bb:cc:dd:ee:01"],"devices":{}}`)
			writeFileT(t, p, raw)
			rs := &rulesStoreEngine{}
			if err := rs.SetTop(d, "hotspot_ssid", "test"); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "aa:bb:cc:dd:ee:01") {
				t.Fatalf("损坏字段导致有效备份被忽略: %s", b)
			}
		})
	}
}

func TestRulesRecoveryKeepsIntactFieldsAndLastKnownGood(t *testing.T) {
	for _, prior := range []string{"cached", "no_backup", "link", "pending"} {
		t.Run(prior, func(t *testing.T) {
			d := t.TempDir()
			p := rulesFilePath(d)
			rs := &rulesStoreEngine{}
			good := `{"devices":{"aa:bb:cc:dd:ee:01":{"mark_id":5,"down_mbps":8}},"blacklist":["aa:bb:cc:dd:ee:01"]}`
			bad := `{"blacklist":["aa:bb:cc:dd:ee:01"],"devices":false}`
			writeFileT(t, p, good)
			switch prior {
			case "cached":
				if _, err := rs.ReadAll(d); err != nil {
					t.Fatal(err)
				}
			case "link":
				target := t.TempDir()
				if err := os.Symlink(target, filepath.Join(d, "data", ".json_backups")); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(target, "rules.json.1.bak"), `{"foreign":true}`)
			case "pending":
				if _, err := stageBackupTransaction(filepath.Join(d, "data"), map[string][]byte{"rules.json": []byte(`{}`)}); err != nil {
					t.Fatal(err)
				}
				bad = good
			}
			writeFileT(t, p, bad)
			err := rs.SetTop(d, "hotspot_ssid", "new")
			if prior != "cached" {
				if err == nil {
					t.Error("规则恢复不确定时不得以空规则完成写入")
				}
				if b, _ := os.ReadFile(p); string(b) != bad {
					t.Fatal("原配置被修改", string(b))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			obs, _, ok := readPolicyRules(d)
			if !ok || !obs[tMAC].Rule.Blocked || obs[tMAC].Rule.DownKbit != 8000 {
				t.Fatal("上次可读的限速与封锁均须保留", obs)
			}
			matches, err := filepath.Glob(p + ".corrupt.*")
			if err != nil || len(matches) != 1 {
				t.Fatal("未保留原配置", matches, err)
			}
			if b, _ := os.ReadFile(matches[0]); string(b) != bad {
				t.Fatal("损坏现场不一致")
			}
		})
	}
}

func TestRulesInodeRefreshAndPrivateSource(t *testing.T) {
	d := t.TempDir()
	p := rulesFilePath(d)
	rs := &rulesStoreEngine{}
	raw := `{"hotspot_ssid":"a","devices":{}}`
	writeFileT(t, p, raw)
	if _, err := rs.ReadAll(d); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	tmp := p + ".new"
	writeFileT(t, tmp, strings.ReplaceAll(raw, `"a"`, `"b"`))
	if err := os.Chtimes(tmp, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	got, err := rs.GetTop(d, "hotspot_ssid")
	if err != nil || got != "b" {
		t.Fatal("同长度同时间的原子替换被忽略", got, err)
	}
	if err := os.Rename(p, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tmp, p); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.ReadAll(d); err == nil {
		t.Fatal("不得跟随规则文件链接")
	}
	if err := rs.SetTop(d, "hotspot_ssid", "c"); err == nil {
		t.Fatal("不得替换规则文件链接")
	}
}
