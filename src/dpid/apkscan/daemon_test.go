package apkscan

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// 人工触发失败时，旧索引仍可能在正常的 24 小时有效期内。
func TestDaemonRetriesIncompleteEnumeration(t *testing.T) {
	for _, scenario := range []string{"manual", "scheduled", "restart", "denied", "uninstall"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				root := filepath.Join(dir, "app")
				out := filepath.Join(dir, "apk_domains.json")
				req := filepath.Join(dir, "request")
				apk := filepath.Join(root, "~~slug", "org.example.one-1", "base.apk")
				writeAPK(t, apk, map[string][]byte{"classes.dex": dexWith("https://api.cachecheck.com/")})
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				seed, err := newTestScanner(root, out).Scan(t.Context())
				must(err)
				if seed.AppCount != 1 {
					t.Fatal("缺少对照应用")
				}
				before, err := os.ReadFile(out)
				must(err)
				if scenario == "scheduled" {
					time.Sleep(25 * time.Hour)
				} else {
					must(os.WriteFile(req, []byte("1"), 0600))
				}
				switch scenario {
				case "denied":
					must(os.Chmod(root, 0))
					defer os.Chmod(root, 0755)
					if _, err := os.ReadDir(root); !os.IsPermission(err) {
						t.Skip("此账户可读无权限目录")
					}
				case "uninstall":
					must(os.Remove(apk))
				default:
					must(os.Rename(root, root+".away"))
				}
				var mu sync.Mutex
				var calls int
				var lastErr error
				observed := func() (int, error) {
					mu.Lock()
					defer mu.Unlock()
					return calls, lastErr
				}
				start := func() context.CancelFunc {
					ctx, stop := context.WithCancel(t.Context())
					go RunDaemon(ctx, newTestScanner(root, out), DaemonOptions{RequestFile: req, OnDone: func(_ *Output, err error) { mu.Lock(); calls++; lastErr = err; mu.Unlock() }})
					synctest.Wait()
					return stop
				}
				stop := start()
				defer func() { stop(); synctest.Wait() }()
				if scenario == "scheduled" {
					time.Sleep(10 * time.Minute)
				} else {
					time.Sleep(time.Minute)
				}
				synctest.Wait()
				first, firstErr := observed()
				if first != 1 {
					t.Fatalf("首次扫描次数 %d", first)
				}
				if scenario == "uninstall" {
					if firstErr != nil || readOut(t, out).AppCount != 0 {
						t.Fatalf("卸载未生效 %v", firstErr)
					}
					return
				}
				after, err := os.ReadFile(out)
				must(err)
				if firstErr == nil || string(after) != string(before) {
					t.Fatalf("目录异常却覆盖了旧索引或报告成功，应用数 %d，错误 %v", readOut(t, out).AppCount, firstErr)
				}
				if scenario == "denied" {
					must(os.Chmod(root, 0755))
				} else {
					must(os.Rename(root+".away", root))
				}
				if scenario == "restart" || scenario == "denied" {
					stop()
					synctest.Wait()
					stop = start()
				}
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				got := readOut(t, out)
				again, againErr := observed()
				if again != 2 || againErr != nil || got.GeneratedAt <= seed.GeneratedAt || len(got.SuffixIndex["cachecheck.com"]) != 1 {
					t.Fatalf("恢复后未重试或索引丢失，次数 %d，生成时间 %d，错误 %v", again, got.GeneratedAt, againErr)
				}
				time.Sleep(20 * time.Minute)
				synctest.Wait()
				if n, _ := observed(); n != 2 {
					t.Fatalf("成功后仍反复重扫 %d", n)
				}
			})
		})
	}
}

// 包文件暂时拒读，权限恢复不会改变 APK 的大小或修改时间。
// 用户重新扫描时应恢复索引，另一个可读包仍可复用。
func TestScanRetryUnreadableAPK(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "app")
	apk := filepath.Join(root, "org.example.one-1", "base.apk")
	writeAPK(t, apk, map[string][]byte{"classes.dex": dexWith("https://api.cachecheck.com/")})
	writeAPK(t, filepath.Join(root, "org.example.two-1", "base.apk"), map[string][]byte{"classes.dex": dexWith("https://api.normalcheck.com/")})
	if err := os.Chmod(apk, 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(apk); err == nil {
		f.Close()
		t.Skip("此账户可读无权限文件")
	} else if !os.IsPermission(err) {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "apk_domains.json")
	scan := func() Output {
		t.Helper()
		if _, err := newTestScanner(root, out).Scan(t.Context()); err != nil {
			t.Fatal(err)
		}
		return readOut(t, out)
	}
	if first := scan(); first.Stats.Failed != 1 || len(first.SuffixIndex["normalcheck.com"]) != 1 {
		t.Fatalf("单个包拒读应记录失败且保留其余包，实际 %+v", first.Stats)
	}
	if err := os.Chmod(apk, 0600); err != nil {
		t.Fatal(err)
	}
	if after := scan(); after.Stats.Scanned != 1 || after.Stats.Reused != 1 || len(after.SuffixIndex["cachecheck.com"]) != 1 {
		t.Fatalf("恢复后重扫仍缺失域名，实际 %+v，索引 %v", after.Stats, after.SuffixIndex)
	}
	if again := scan(); again.Stats.Reused != 2 || len(again.SuffixIndex["cachecheck.com"]) != 1 {
		t.Errorf("恢复后应复用两个有效包，实际 %+v", again.Stats)
	}
}
