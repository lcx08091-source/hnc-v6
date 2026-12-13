package runfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func scratchOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func scratchDir(t *testing.T, root, name string, files ...string) string {
	t.Helper()
	path := filepath.Join(root, name)
	scratchOK(t, os.Mkdir(path, 0700))
	for _, file := range files {
		scratchOK(t, os.WriteFile(filepath.Join(path, file), []byte("test"), 0644))
	}
	return path
}

func scratchGone(int) error { return syscall.ESRCH }

func scratchCheck(t *testing.T, root string, now time.Time, probe func(int) error, want int) {
	t.Helper()
	got, err := pruneScratch(root, now, probe)
	scratchOK(t, err)
	if got != want {
		t.Fatalf("回收目录数=%d，预期 %d", got, want)
	}
}

func TestScratch620WhitelistsAndAge(t *testing.T) {
	root := t.TempDir()
	d := scratchDir(t, root, ".stale.23.aB4G5x", "clients", "scan", "seen", "v4", "v6", "stderr", "plan")
	p := scratchDir(t, root, ".tc-plan.42.q1Wy6H", "rules", "live", "flat", "apps", "app_json", "limit_policies", "app_controls", "conn_blocks")
	scratchDir(t, root, ".tc-plan.9.ABC123") // 仅建好目录就中断
	now := time.Now().Truncate(time.Second).Add(time.Hour)
	cutoff := now.Add(-10 * time.Minute)
	scratchOK(t, os.Chtimes(d, cutoff, cutoff))
	scratchOK(t, os.Chtimes(filepath.Join(p, "app_controls"), cutoff, cutoff))
	scratchCheck(t, root, now.Add(-time.Second), scratchGone, 1)
	scratchCheck(t, root, now, scratchGone, 2)
	left, err := os.ReadDir(root)
	scratchOK(t, err)
	if len(left) != 0 {
		t.Fatalf("残留文件: %v", left)
	}
}

func TestScratch620RejectUntrusted(t *testing.T) {
	root := t.TempDir()
	now := time.Now().Add(time.Hour)
	for _, name := range []string{".stale.12abcd", ".tc-plan.12abcd", ".tc-plan.0.123456", ".tc-plan.01.123456",
		".stale.-1.123456", ".stale.+1.123456", ".stale.2147483648.123456", ".stale.42.aBc_ef",
		".stale.42.12345", ".stale.42.1234567", ".stale.42.123456.tmp", ".unknown.42.123456"} {
		scratchDir(t, root, name, "clients")
	}
	scratchCheck(t, root, now, func(pid int) error { t.Fatalf("非法目录名触发探测 pid=%d", pid); return nil }, 0)
	foreign := scratchDir(t, root, "other", "clients")
	scratchOK(t, os.Symlink(foreign, filepath.Join(root, ".stale.42.LiNkEd")))
	scratchCheck(t, root, now, scratchGone, 0)
	_, err := os.Stat(filepath.Join(foreign, "clients"))
	scratchOK(t, err)

	for _, test := range []string{"混入文件", "跨类型", "子目录", "文件过新", "目录过新", "未来时间", "目录权限", "可写", "可执行", "超长策略", "硬链接", "悬挂链接", "链接", "管道", "无权限探测", "探测失败"} {
		t.Run(test, func(t *testing.T) {
			base := t.TempDir()
			dir := scratchDir(t, base, ".tc-plan.37.aB3D4Z", "rules")
			path := filepath.Join(dir, "conn_blocks")
			probe := scratchGone
			switch test {
			case "混入文件":
				scratchOK(t, os.WriteFile(filepath.Join(dir, "unknown"), nil, 0600))
			case "跨类型":
				scratchOK(t, os.WriteFile(filepath.Join(dir, "clients"), nil, 0600))
			case "子目录":
				scratchOK(t, os.Mkdir(path, 0700))
			case "目录权限":
				scratchOK(t, os.Chmod(dir, 0755))
			case "目录过新":
				scratchOK(t, os.Chtimes(dir, now, now))
			case "硬链接":
				scratchOK(t, os.Link(filepath.Join(foreign, "clients"), path))
			case "链接":
				scratchOK(t, os.Symlink(filepath.Join(foreign, "clients"), path))
			case "悬挂链接":
				scratchOK(t, os.Symlink("missing", path))
			case "管道":
				scratchOK(t, syscall.Mkfifo(path, 0600))
			case "无权限探测":
				probe = func(int) error { return syscall.EPERM }
			case "探测失败":
				probe = func(int) error { return syscall.EINVAL }
			default:
				scratchOK(t, os.WriteFile(path, nil, 0600))
				switch test {
				case "文件过新":
					scratchOK(t, os.Chtimes(path, now, now))
				case "未来时间":
					scratchOK(t, os.Chtimes(path, now, now.Add(time.Hour)))
				case "可写":
					scratchOK(t, os.Chmod(path, 0660))
				case "可执行":
					scratchOK(t, os.Chmod(path, 0700))
				case "超长策略":
					scratchOK(t, os.Truncate(path, (512<<10)+1))
				}
			}
			scratchCheck(t, base, now, probe, 0)
			_, err := os.Stat(filepath.Join(dir, "rules"))
			scratchOK(t, err)
		})
	}
}

func TestScratch620RecheckGeneration(t *testing.T) {
	for _, kind := range []string{"进程复用", "快照更新", "目录换代", "运行目录换代"} {
		t.Run(kind, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "run")
			scratchOK(t, os.Mkdir(root, 0700))
			name := ".stale.42.aBcDeF"
			dir := scratchDir(t, root, name, "clients", "scan")
			calls := 0
			probe := func(pid int) error {
				if pid != 42 {
					t.Fatalf("PID=%d", pid)
				}
				calls++
				if calls == 2 {
					switch kind {
					case "进程复用":
						return nil
					case "快照更新":
						scratchOK(t, os.WriteFile(filepath.Join(dir, "scan"), []byte("updated"), 0600))
					case "目录换代":
						scratchOK(t, os.Rename(dir, dir+".old"))
						scratchDir(t, root, name, "clients", "scan")
						dir += ".old"
					case "运行目录换代":
						scratchOK(t, os.Rename(root, root+".old"))
						scratchOK(t, os.Symlink(root+".old", root))
						dir = filepath.Join(root+".old", name)
					}
				}
				return syscall.ESRCH
			}
			scratchCheck(t, root, time.Now().Add(time.Hour), probe, 0)
			if calls != 2 {
				t.Fatalf("探测次数=%d", calls)
			}
			for _, file := range []string{"clients", "scan"} {
				_, err := os.Lstat(filepath.Join(dir, file))
				scratchOK(t, err)
			}
		})
	}
}

func TestScratch620Bounded(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 70; i++ {
		scratchDir(t, root, fmt.Sprintf(".stale.4.%06d", i), "clients")
	}
	calls := 0
	now := time.Now().Add(time.Hour)
	scratchCheck(t, root, now, func(int) error { calls++; return nil }, 0)
	if calls != 64 {
		t.Fatalf("单次探测数=%d", calls)
	}
	for _, n := range []int{16, 16, 16, 16, 6, 0} {
		scratchCheck(t, root, now, scratchGone, n)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	scratchOK(t, os.Symlink(root, alias))
	if n, err := pruneScratch(alias, now, scratchGone); n != 0 || err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("接受了链接目录: %d, %v", n, err)
	}
}
