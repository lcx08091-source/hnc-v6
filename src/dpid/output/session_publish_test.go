package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 仅在本测试目录下探测进程内序号。一次刷新含三份快照，每份独占创建最多尝试两次。
// 这样只拒绝指定目标的新写入，原文件保持普通、可读、可撤销。
func blockSnapshotWrite(t *testing.T, path string) {
	t.Helper()
	err := atomicWrite(filepath.Join(filepath.Dir(path), "missing", "probe"), nil, 0644)
	var e *os.PathError
	if !errors.As(err, &e) || !os.IsNotExist(err) {
		t.Fatalf("未能取得临时名 %v", err)
	}
	seq, err := strconv.ParseUint(e.Path[strings.LastIndex(e.Path, ".")+1:], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 3*2; i++ {
		tmp := fmt.Sprintf("%s.tmp.%d.%d", path, os.Getpid(), seq+i)
		if err := os.WriteFile(tmp, []byte("reserved"), 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if b, err := os.ReadFile(tmp); err != nil || string(b) != "reserved" {
				t.Errorf("临时名被误清 %s %v", tmp, err)
			}
			if err := os.Remove(tmp); err != nil {
				t.Error(err)
			}
		})
	}
}

const oldRemote = "203.0.113.88"
const oldClient = "aa:bb:cc:dd:ee:01"

func publishedSession(t *testing.T) (*Writer, *IPNameTable, string, time.Time) {
	t.Helper()
	dir := t.TempDir()
	w := NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
	names := NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	w.SetIPNameTable(names)
	now := time.Now()
	names.RecordDNS("first.example", []string{oldRemote}, 86400, now, oldClient)
	names.RecordDNS("self.example", []string{"203.0.113.80"}, 86400, now, SelfCaptureScope)
	w.IPAppMap.Record(oldRemote, "sample", "Sample", "download", now.Unix(), "tls", oldClient)
	if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		if b, err := os.ReadFile(filepath.Join(dir, file)); err != nil || !bytes.Contains(b, []byte(oldRemote)) {
			t.Fatalf("缺少重置前证据 %s %q %v", file, b, err)
		}
	}
	return w, names, dir, now
}

func TestDPIResetRevokesOldSnapshotOnWriteFailure(t *testing.T) {
	for _, target := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		t.Run(target, func(t *testing.T) {
			w, names, dir, now := publishedSession(t)
			t.Run("换口", func(t *testing.T) {
				blockSnapshotWrite(t, filepath.Join(dir, target))
				if err := w.ResetHotspotEvidence(now); !errors.Is(err, os.ErrExist) {
					t.Fatalf("写入错误未传播 %v", err)
				}
				for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
					b, err := os.ReadFile(filepath.Join(dir, file))
					if err != nil && !os.IsNotExist(err) || bytes.Contains(b, []byte(oldRemote)) {
						t.Errorf("旧映射可读 %s %q %v", file, b, err)
					}
					if file == "ip_app_map.json" && target == "ip_app_map.flat" && !json.Valid(b) {
						t.Errorf("已发布的新 JSON 被误清 %q", b)
					}
				}
			})
			if _, ok := names.LookupForClient("203.0.113.80", SelfCaptureScope, now); !ok {
				t.Fatal("本机采集丢失")
			}
			if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
				b, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || bytes.Contains(b, []byte(oldRemote)) ||
					(strings.HasSuffix(file, ".json") && !json.Valid(b)) ||
					(file == "dpi_ipname.json" && !bytes.Contains(b, []byte("self.example"))) ||
					(file == "ip_app_map.flat" && len(b) != 0) {
					t.Errorf("未恢复有效快照 %s %q %v", file, b, err)
				}
			}
		})
	}
}

func TestDPIResetRetainsOrdinaryRefreshAndSelf(t *testing.T) {
	for _, target := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		t.Run(target, func(t *testing.T) {
			w, names, dir, now := publishedSession(t)
			path := filepath.Join(dir, target)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			blockSnapshotWrite(t, path)
			names.RecordDNS("second.example", []string{"203.0.113.9"}, 86400, now, oldClient)
			w.IPAppMap.Record("203.0.113.9", "next", "Next", "video", now.Unix(), "tls", oldClient)
			if err := errors.Join(names.Flush(now), w.IPAppMap.Flush(now)); !errors.Is(err, os.ErrExist) {
				t.Fatalf("普通刷新没有返回写入错误 %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("普通刷新误清上次证据 %q %v", after, err)
			}
		})
	}
	w, _, dir, now := publishedSession(t)
	if err := w.ResetHotspotEvidence(now); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "dpi_ipname.json")
	before, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(before, []byte("self.example")) || bytes.Contains(before, []byte(oldRemote)) {
		t.Fatalf("本机快照无效 %q %v", before, err)
	}
	for i := 0; i < 2; i++ {
		t.Run("仅本机", func(t *testing.T) {
			blockSnapshotWrite(t, path)
			if err := w.ResetHotspotEvidence(now); !errors.Is(err, os.ErrExist) {
				t.Fatalf("未传播换代失败 %v", err)
			}
			if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("仅有本机记录的快照被误清 %q %v", after, err)
			}
		})
	}
}

func TestDPIResetProtectsOtherFiles(t *testing.T) {
	for _, kind := range []string{"regular", "symlink", "directory", "hardlink", "rewritten", "before-start"} {
		t.Run(kind, func(t *testing.T) {
			w, names, dir, now := publishedSession(t)
			app := filepath.Join(dir, "ip_app_map.json")
			path := filepath.Join(dir, "ip_app_map.flat")
			third := filepath.Join(dir, "other")
			old, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			body := bytes.Repeat([]byte("Z"), int(old.Size()))
			switch kind {
			case "regular":
				must(os.WriteFile(third, body, 0644))
				must(os.Rename(third, path))
				must(os.Chtimes(path, old.ModTime(), old.ModTime()))
			case "symlink":
				must(os.WriteFile(third, body, 0644))
				must(os.Remove(path))
				must(os.Symlink(third, path))
			case "directory":
				must(os.Remove(path))
				must(os.Mkdir(path, 0700))
			case "hardlink":
				must(os.Link(path, third))
			case "rewritten":
				must(os.WriteFile(path, body, 0644))
				must(os.Chtimes(path, old.ModTime(), old.ModTime()))
			case "before-start":
				w = NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
				w.SetIPNameTable(names)
			}
			observed, err := os.Lstat(path)
			must(err)
			var before []byte
			if !observed.IsDir() {
				before, err = os.ReadFile(path)
				must(err)
			}
			check := func() {
				t.Helper()
				st, err := os.Lstat(path)
				if err != nil || !os.SameFile(st, observed) || st.Mode() != observed.Mode() {
					t.Fatalf("误删或替换第三方对象 %v", err)
				}
				if !st.IsDir() {
					if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
						t.Fatalf("误改第三方内容 %q %v", after, err)
					}
				}
			}
			t.Run("重置", func(t *testing.T) {
				blockSnapshotWrite(t, app)
				if err := w.ResetHotspotEvidence(now); !errors.Is(err, os.ErrExist) {
					t.Fatalf("应用 JSON 写失败未上报 %v", err)
				}
				check()
			})
			if kind == "before-start" {
				return // 原子刷新可以替换旧进程租约，失败补救不能猜测权属。
			}
			if err := w.IPAppMap.Flush(now); err == nil {
				t.Fatal("重试未报告外部文件冲突")
			}
			check()
			must(os.Remove(path))
			must(w.IPAppMap.Flush(now))
		})
	}
}

func TestDPIResetFlowSnapshotFailure(t *testing.T) {
	for _, mode := range []string{"refresh", "reset", "hardlink"} {
		t.Run(mode, func(t *testing.T) {
			l := testFlowLog(t)
			now := time.Now()
			l.Record(oldClient, "192.168.43.2", 40000, oldRemote, 443, false, "t13d_x_y", nil, "first.example", now)
			if err := l.Flush(now); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(l.path)
			if err != nil || !bytes.Contains(before, []byte(oldRemote)) {
				t.Fatalf("缺少旧五元组 %q %v", before, err)
			}
			session := l.session
			t.Run("冲突", func(t *testing.T) {
				blockSnapshotWrite(t, l.path)
				if mode == "hardlink" {
					link := filepath.Join(filepath.Dir(l.path), "other")
					if err := os.Link(l.path, link); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if err := os.Remove(link); err != nil {
							t.Error(err)
						}
					})
				}
				if mode == "refresh" {
					l.Record(oldClient, "192.168.43.2", 40001, oldRemote, 443, false, "t13d_x_y", nil, "second.example", now)
					err = l.Flush(now)
				} else {
					err = l.ResetSession(now)
				}
				if err == nil || !l.dirty {
					t.Fatalf("缺少错误或待重试状态 %v dirty=%v", err, l.dirty)
				}
				after, err := os.ReadFile(l.path)
				if mode == "reset" {
					if err != nil && !os.IsNotExist(err) || bytes.Contains(after, []byte(oldRemote)) {
						t.Errorf("旧会话五元组仍可读 %s %v", after, err)
					}
				} else if err != nil || !bytes.Equal(before, after) {
					t.Errorf("误清五元组 %q %v", after, err)
				}
			})
			if err := l.Flush(now); err != nil {
				t.Fatal(err)
			}
			var out flowLogFile
			b, err := os.ReadFile(l.path)
			if err != nil || json.Unmarshal(b, &out) != nil || l.dirty ||
				(mode != "refresh" && (out.Session <= session || len(out.Flows) != 0 || out.Seq != 1)) ||
				(mode == "refresh" && (out.Session != session || len(out.Flows) != 2)) {
				t.Errorf("重试后五元组异常 %q %v", b, err)
			}
		})
	}
}

func TestDPIResetSerializesEvidenceFlush(t *testing.T) {
	w, names, dir, now := publishedSession(t)
	names.RecordConnName(oldRemote, "first.example", IPNameSrcSNI, now, oldClient)
	start := make(chan struct{})
	done := make(chan error, 4)
	for _, flush := range []func(time.Time) error{names.Flush, w.IPAppMap.Flush, names.Flush, w.IPAppMap.Flush} {
		go func() {
			<-start
			done <- flush(now)
		}()
	}
	close(start)
	err := w.ResetHotspotEvidence(now)
	for range 4 {
		err = errors.Join(err, <-done)
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		b, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || bytes.Contains(b, []byte(oldRemote)) ||
			(file == "dpi_ipname.json" && !bytes.Contains(b, []byte("self.example"))) {
			t.Fatalf("并发刷新覆盖了换代结果 %s %q %v", file, b, err)
		}
	}
}
