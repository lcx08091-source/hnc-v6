//go:build linux || android

package alert

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

func checkAlertFile(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func seedAlertClear(t *testing.T) (Config, Alert) {
	t.Helper()
	cfg := NewConfig(t.TempDir())
	a := Alert{ID: "same_hour", Ts: 1800000123, Kind: "anomaly_traffic"}
	checkAlertFile(t, Append(cfg.AlertsJSONLPath, a))
	checkAlertFile(t, MarkSeen(cfg, []string{a.ID}))
	return cfg, a
}

func assertAlertClearState(t *testing.T, cfg Config, rows, seen int) {
	t.Helper()
	list, ids, err := ReadRecentWithSeen(cfg, 10)
	checkAlertFile(t, err)
	_, original := ids["same_hour"]
	if len(list) != rows || len(ids) != seen || original != (seen > 0) || (rows == 1 && list[0].ID != "same_hour") {
		t.Fatalf("日志=%+v 已读=%v，应有 %d 条、%d 个已读", list, ids, rows, seen)
	}
	for _, pat := range []string{"*.clear-*", "*.tmp.*"} {
		files, err := filepath.Glob(filepath.Join(cfg.HNCDir, "run", pat))
		checkAlertFile(t, err)
		if len(files) > 0 {
			t.Fatalf("遗留文件 %v", files)
		}
	}
}

// 子进程只限制本次清空写入。空日志无需配额，空已读集合需要 10 字节。
func TestAlertClearWriteLimit(t *testing.T) {
	if os.Getenv("HNC_TEST_ALERT_CLEAR_LIMIT") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestAlertClearWriteLimit$", "-test.v", "-test.timeout=10s")
		cmd.Env = append(os.Environ(), "HNC_TEST_ALERT_CLEAR_LIMIT=1")
		out, err := cmd.CombinedOutput()
		t.Logf("%s", out)
		checkAlertFile(t, err)
		return
	}
	signal.Ignore(syscall.SIGXFSZ)
	var original syscall.Rlimit
	checkAlertFile(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &original))
	for _, limit := range []uint64{9, 10} {
		cfg, a := seedAlertClear(t)
		capped := original
		capped.Cur = limit
		checkAlertFile(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &capped))
		err := Clear(cfg)
		checkAlertFile(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &original))
		t.Logf("限写 %d 字节，清空错误 %v", limit, err)
		if limit < 10 {
			if err == nil {
				t.Fatal("清空必须失败")
			}
			assertAlertClearState(t, cfg, 1, 1)
			checkAlertFile(t, Clear(cfg))
		} else {
			checkAlertFile(t, err)
		}
		assertAlertClearState(t, cfg, 0, 0)
		checkAlertFile(t, Append(cfg.AlertsJSONLPath, a))
		assertAlertClearState(t, cfg, 1, 0)
	}
}

func TestAlertClearRequiresLockAndBothTargets(t *testing.T) {
	for _, part := range []string{"lock", "seen", "log"} {
		t.Run(part, func(t *testing.T) {
			cfg, _ := seedAlertClear(t)
			path := map[string]string{"lock": cfg.AlertsJSONLPath + ".lock", "seen": seenPathFromCfg(cfg), "log": cfg.AlertsJSONLPath}[part]
			checkAlertFile(t, os.Rename(path, path+".saved"))
			checkAlertFile(t, os.Mkdir(path, 0700))
			if Clear(cfg) == nil {
				t.Fatal("清空必须失败")
			}
			checkAlertFile(t, os.Remove(path))
			checkAlertFile(t, os.Rename(path+".saved", path))
			assertAlertClearState(t, cfg, 1, 1)
		})
	}
}

// 模拟两次替换间进程退出。日志没有提交时恢复原已读文件，提交后绝不恢复旧已读。
func TestAlertClearRecovery(t *testing.T) {
	for _, stage := range []string{"backup", "seen", "log", "next_mark"} {
		t.Run(stage, func(t *testing.T) {
			cfg, a := seedAlertClear(t)
			log, seen := cfg.AlertsJSONLPath, seenPathFromCfg(cfg)
			checkAlertFile(t, os.WriteFile(log+".clear-next", nil, 0600))
			checkAlertFile(t, os.WriteFile(seen+".clear-next", []byte(`{"ids":[]}`), 0600))
			checkAlertFile(t, os.Rename(seen, seen+".clear-prev"))
			if stage != "backup" {
				checkAlertFile(t, os.Rename(seen+".clear-next", seen))
			}
			switch stage {
			case "log":
				checkAlertFile(t, os.Rename(log+".clear-next", log))
				checkAlertFile(t, Append(log, a))
				assertAlertClearState(t, cfg, 1, 0)
			case "next_mark":
				checkAlertFile(t, MarkSeen(cfg, []string{"another"}))
				assertAlertClearState(t, cfg, 1, 2)
			default:
				assertAlertClearState(t, cfg, 1, 1)
			}
		})
	}
}

// 部分清理必须保留其余类型。无法读取已读集合时不可先删日志。
func TestAlertClearSelectiveRecovery(t *testing.T) {
	cfg, a := seedAlertClear(t)
	leak := Alert{ID: "to_drop", Kind: "leakguard", Ts: a.Ts + 1}
	checkAlertFile(t, Append(cfg.AlertsJSONLPath, leak))
	checkAlertFile(t, MarkSeen(cfg, []string{leak.ID}))
	seen := seenPathFromCfg(cfg)
	saved, err := os.ReadFile(seen)
	checkAlertFile(t, err)
	checkAlertFile(t, os.WriteFile(seen, []byte(`{"ids":null}`), 0600))
	if PurgeLeakGuard(cfg, nil) == nil {
		t.Fatal("已读损坏仍报告成功")
	}
	checkAlertFile(t, os.WriteFile(seen, saved, 0600))
	assertAlertClearState(t, cfg, 2, 2)
	checkAlertFile(t, PurgeLeakGuard(cfg, nil))
	assertAlertClearState(t, cfg, 1, 1)
}
