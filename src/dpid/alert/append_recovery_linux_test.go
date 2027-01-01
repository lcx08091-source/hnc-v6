package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// 仅对子进程限制单文件大小，保留真正的短写、账本原子替换和文件锁。
func TestDiscoveryWriteRecovery(t *testing.T) {
	if os.Getenv("HNC_TEST_DISCOVERY_WRITE") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDiscoveryWriteRecovery$", "-test.timeout=20s")
		cmd.Env = append(os.Environ(), "HNC_TEST_DISCOVERY_WRITE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	signal.Ignore(syscall.SIGXFSZ)
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
		t.Fatal(err)
	}
	for _, room := range []int{0, 1, 24, -1, 256, 4096} {
		t.Run(strconv.Itoa(room), func(t *testing.T) {
			cfg, keys := eventFixture(t)
			for i := 0; i < 8; i++ {
				if err := MarkKnown(cfg, fmt.Sprintf("02:aa:bb:cc:dd:%02x", i)); err != nil {
					t.Fatal(err)
				}
			}
			if err := Append(cfg.AlertsJSONLPath, Alert{ID: "old", Kind: "test"}); err != nil {
				t.Fatal(err)
			}
			old, err := os.ReadFile(cfg.AlertsJSONLPath)
			if err != nil {
				t.Fatal(err)
			}
			event := DeviceEvent{Devices: map[string]Device{firstMAC: {Hostname: "new"}}, Joined: map[string]bool{firstMAC: true}}
			space := room
			if room == -1 {
				b, err := json.Marshal(unknownAlert(firstMAC, event.Devices[firstMAC], time.Now().Unix()))
				if err != nil {
					t.Fatal(err)
				}
				space = len(b) // 正好只缺换行
			}
			limited := orig
			limited.Cur = uint64(len(old) + space)
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
				t.Fatal(err)
			}
			n, firstErr := ScanDevices(cfg, event)
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &orig); err != nil {
				t.Fatal(err)
			}
			wrote := room >= 256
			if (firstErr != nil) != (room < 4096) || (n == 1) != wrote {
				t.Fatalf("落盘数 %d，错误 %v", n, firstErr)
			}
			if b, err := os.ReadFile(cfg.AlertsJSONLPath); err != nil || !wrote && !bytes.Equal(b, old) {
				t.Fatalf("短写未回滚 %q %v", b, err)
			}
			event.Joined = nil
			retry, err := ScanDevices(cfg, event)
			if err != nil || n+retry != 1 {
				t.Fatalf("重试新增 %d，错误 %v", retry, err)
			}
			if n, err = ScanDevices(cfg, event); n != 0 || err != nil {
				t.Fatalf("再次扫描 %d %v", n, err)
			}
			if err := Append(cfg.AlertsJSONLPath, Alert{ID: "later", Kind: "test"}); err != nil {
				t.Fatal(err)
			}
			rows, err := ListRecent(cfg, 10)
			if err != nil || len(rows) != 3 || rows[0].ID != "later" || rows[1].MAC != firstMAC || rows[2].ID != "old" {
				t.Fatalf("告警 %+v，错误 %v", rows, err)
			}
			if ledger, err := KnownDevices(cfg); err != nil || len(ledger) != 9 || ledger[firstMAC].FirstSeen == 0 {
				t.Fatalf("设备账本 %+v %v", ledger, err)
			}
			want := []string{"online", "unknown"}
			if wrote {
				want = []string{"unknown_online"}
			}
			if !slices.Equal(*keys, want) {
				t.Fatalf("通知 %v，预期 %v", *keys, want)
			}
		})
	}
}

func TestAppendInterruptedTail(t *testing.T) {
	for _, tc := range []struct {
		tail string
		want int
	}{
		{`{"id":"partial"`, 2}, {`{"id":"complete","kind":"test"}`, 3},
	} {
		cfg, _ := eventFixture(t)
		path := cfg.AlertsJSONLPath
		if err := os.WriteFile(path, []byte("{\"id\":\"old\",\"kind\":\"test\"}\n"+tc.tail), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Append(path, Alert{ID: "fresh", Kind: "test"}); err != nil {
			t.Fatal(err)
		}
		rows, err := ListRecent(cfg, 10)
		if err != nil || len(rows) != tc.want || rows[0].ID != "fresh" || rows[tc.want-1].ID != "old" || tc.want == 3 && rows[1].ID != "complete" {
			t.Fatalf("末行 %q 恢复后 %+v，错误 %v", tc.tail, rows, err)
		}
	}
}

func TestAppendUnreadableRotation(t *testing.T) {
	cfg, _ := eventFixture(t)
	path := cfg.AlertsJSONLPath
	const width = 256
	var seed bytes.Buffer
	for i := 0; i < alertsMaxFileBytes/width; i++ {
		fmt.Fprintf(&seed, "%*s\n", width-1, fmt.Sprintf(`{"id":"old_%d","kind":"test"}`, i))
	}
	if err := os.WriteFile(path, seed.Bytes(), 0200); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); !os.IsPermission(err) {
		t.Skip("当前进程能绕过只写权限")
	}
	next := Alert{ID: "fresh", Kind: "test"}
	if err := Append(path, next); err == nil {
		t.Fatal("轮转无法读取旧记录却返回成功")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, seed.Bytes()) {
		t.Fatalf("轮转失败后旧记录被改写 %v", err)
	}
	if err := Append(path, next); err != nil {
		t.Fatal(err)
	}
	rows, err := ListRecent(cfg, 10000)
	if err != nil || len(rows) != alertsKeepBytes/width+1 || rows[0].ID != "fresh" || rows[1].ID != "old_8191" || rows[len(rows)-1].ID != "old_4096" {
		t.Fatalf("恢复后应保留边界对齐的完整尾段和一条新记录，得到 %d 条，错误 %v", len(rows), err)
	}
}
