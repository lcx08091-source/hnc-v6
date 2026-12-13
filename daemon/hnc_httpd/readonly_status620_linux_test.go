package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// 只用临时目录、内存响应和显式的邻居桩。旧实现阻塞时主动释放管道，避免泄露线程。
func requireReadonlyFIFO620(t *testing.T, path string, read func()) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); read() }()
	select {
	case <-done:
		return
	case <-time.After(750 * time.Millisecond):
		if fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			_ = syscall.Close(fd)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("释放管道后读取仍未退出")
		}
		t.Fatal("读取阻塞在 FIFO，直到外部写端接入")
	}
}

type readonlySSE620 struct {
	*httptest.ResponseRecorder
	onFlush func()
}

func (w *readonlySSE620) SetWriteDeadline(time.Time) error { return nil }
func (w *readonlySSE620) Flush() {
	w.ResponseRecorder.Flush()
	if w.onFlush != nil {
		w.onFlush()
	}
}

func TestReadonlyStatus620FIFO(t *testing.T) {
	for _, tc := range []struct {
		name, path string
		read       func(*server, string)
	}{
		{"autorate", "run/autorate.json", func(s *server, _ string) { _ = s.shaperArbiter().Snapshot() }},
		{"shaper", "data/rules.json", func(s *server, _ string) { _, _ = readStaticShaperDiskBps(s.hncDir) }},
		{"json", "data/devices.json", func(s *server, p string) { _, _ = s.jsonCache.read(p) }},
		{"uncached", "run/dpi_state.json", func(_ *server, p string) { _, _ = (*jsonFileCache)(nil).read(p) }},
		{"interface", "run/iface_detect.json", func(s *server, _ string) { _ = s.currentHotspotIface() }},
		{"compat", "run/qdisc_caps.json", func(_ *server, p string) { _ = readCompatRawJSON(p) }},
		{"neigh", "run/hnc_state", func(s *server, _ string) { _, _ = readActiveHotspotIfaceFromState(s.hncDir) }},
		{"events", "run/hnc_state", func(s *server, _ string) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.apiEvents(&readonlySSE620{httptest.NewRecorder(), cancel}, httptest.NewRequest("GET", "/api/events", nil).WithContext(ctx))
		}},
		{"module", "module.prop", func(s *server, _ string) { _ = readModulePropField(s.hncDir, "version") }},
		{"service", "run/service.path", func(s *server, _ string) { _ = readModulePropField(s.hncDir, "version") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
			t.Cleanup(func() { rootShaperArbiterRegistry.Delete(s) })
			if tc.name == "module" {
				writeFileT(t, filepath.Join(s.hncDir, "run", "service.path"), s.hncDir+"-module")
			}
			if tc.name == "service" {
				writeFileT(t, filepath.Join(s.hncDir, "module.prop"), "version=v1\n")
			}
			p := filepath.Join(s.hncDir, tc.path)
			requireReadonlyFIFO620(t, p, func() { tc.read(s, p) })
		})
	}
}

func TestReadonlyStatus620JSONIdentity(t *testing.T) {
	for _, cache := range []*jsonFileCache{nil, newJSONFileCache()} {
		dir := t.TempDir()
		p := filepath.Join(dir, "data", "devices.json")
		writeFileT(t, p, `{}`)
		if obj, err := cache.read(p); err != nil || !deviceSnapshotAvailable(obj.(map[string]any)) {
			t.Fatal(obj, err)
		}
		if err := os.Rename(p, p+".old"); err != nil {
			t.Fatal(err)
		}
		// 软链仍指向原 inode。命中 size/mtime/SameFile 也不得绕过检查。
		if err := os.Symlink(p+".old", p); err != nil {
			t.Fatal(err)
		}
		if obj, err := cache.read(p); err == nil || obj != nil {
			t.Errorf("软链被当作正常设备表 %+v %v", obj, err)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, p, `{"client":{"online":true}}`)
		if obj, err := cache.read(p); err != nil || obj.(map[string]any)["client"] == nil {
			t.Fatal("恢复未重新读取", obj, err)
		}
		if err := os.Rename(filepath.Dir(p), filepath.Join(dir, "old")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "old"), filepath.Dir(p)); err != nil {
			t.Fatal(err)
		}
		if obj, err := cache.read(p); err == nil || obj != nil {
			t.Errorf("目录软链被当作正常设备表 %+v %v", obj, err)
		}
	}
}

func TestReadonlyStatus620JSONSize(t *testing.T) {
	// 边界值用有效 JSON 加空白填充，不能因解码本身失败而误判限长已生效。
	for _, tt := range []struct {
		path  string
		limit int
	}{
		{"data/rules.json", controlRulesMaxBytes},
		{"data/devices.json", 16 << 20},
		{"run/capabilities.json", 1 << 20},
	} {
		t.Run(tt.path, func(t *testing.T) {
			cache := newJSONFileCache()
			p := filepath.Join(t.TempDir(), tt.path)
			writeFileT(t, p, `{}`)
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			pad := bytes.Repeat([]byte(" "), 4096)
			for i := 2; i < tt.limit; i += len(pad) {
				if _, err := f.Write(pad[:min(len(pad), tt.limit-i)]); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := cache.read(p); err != nil {
				t.Fatal("合法边界被截断", err)
			}
			if _, err := f.Write([]byte(" ")); err != nil {
				t.Fatal(err)
			}
			if obj, err := cache.read(p); err == nil || obj != nil {
				t.Errorf("超限仍可读取 %+v %v", obj, err)
			}
		})
	}
}

func TestReadonlyStatus620Capabilities(t *testing.T) {
	s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
	capPath := filepath.Join(s.hncDir, "run", "capabilities.json")
	qdiscPath := filepath.Join(s.hncDir, "run", "qdisc_caps.json")
	check := func(capOK, qdiscOK bool) {
		t.Helper()
		w := httptest.NewRecorder()
		s.apiCapabilities(w, httptest.NewRequest("GET", "/api/capabilities", nil))
		var obj map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &obj) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		if obj["available"] != capOK || (obj["capabilities"] != nil) != capOK || (obj["qdisc_caps"] != nil) != qdiscOK {
			t.Errorf("能力可用性不符 %s", w.Body.String())
		}
	}
	writeFileT(t, qdiscPath, `{"chosen":"sfq"}`)
	check(false, true)
	for _, body := range []string{"null", `["bad"]`, `"bad"`, `{`} {
		writeFileT(t, capPath, body)
		check(false, true)
	}
	writeFileT(t, capPath, "{}")
	writeFileT(t, qdiscPath, `[42]`)
	check(true, false)
	if err := os.Remove(qdiscPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(capPath, qdiscPath); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	if raw := readCompatRawJSON(qdiscPath); raw != nil {
		t.Errorf("兼容报告导出软链内容 %s", raw)
	}
}

func TestReadonlyStatus620Hotspot(t *testing.T) {
	s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
	p := filepath.Join(s.hncDir, "run", "hnc_state")
	for _, bad := range []string{"ACTIVE:", "ACTIVE:../old", "ACTIVE:ap0\nPENDING", "ACTIVE:ap0 stale", "ACTIVE:ap0" + strings.Repeat(" ", 130)} {
		writeFileT(t, p, bad)
		if v := s.currentHotspotIface(); v != "" || hotspotActiveFromState(s.hncDir, "", "", 0) {
			t.Errorf("损坏状态 %q 被视为在线 %q", bad, v)
		}
		if v, ok := readActiveHotspotIfaceFromState(s.hncDir); ok || v != "" {
			t.Errorf("损坏状态 %q 触发邻居读取 %q", bad, v)
		}
	}
	writeFileT(t, p, "ACTIVE:ap0\n")
	if v := s.currentHotspotIface(); v != "ap0" || !hotspotActiveFromState(s.hncDir, "", "", 0) {
		t.Fatal(v)
	}
	if err := os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".old", p); err != nil {
		t.Fatal(err)
	}
	if s.currentHotspotIface() != "" || hotspotActiveFromState(s.hncDir, "", "", 0) {
		t.Error("链接的 ACTIVE 被视为在线")
	}
}

func TestReadonlyStatus620NeighAck(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	installNeighTestHooks(t, &now, &sync.Mutex{}, 1, nil)
	p := filepath.Join(dir, "run", "devices.refresh")
	writeFileT(t, p, "123-456\n")
	if err := os.Symlink(p, p+".ack"); err != nil {
		t.Fatal(err)
	}
	if !observeRefreshAckForNeighFallback(dir) {
		t.Fatal("软链假回执关闭了只读采样")
	}
	if err := os.Remove(p + ".ack"); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, p+".ack", "123-456\n")
	if observeRefreshAckForNeighFallback(dir) {
		t.Fatal("真实回执未关闭只读采样")
	}
}

func TestReadonlyStatus620Selfcheck(t *testing.T) {
	dir := t.TempDir()
	selfcheckState.mu.Lock()
	last, loaded := selfcheckState.last, selfcheckState.loaded
	selfcheckState.last, selfcheckState.loaded = nil, false
	selfcheckState.mu.Unlock()
	t.Cleanup(func() {
		selfcheckState.mu.Lock()
		selfcheckState.last, selfcheckState.loaded = last, loaded
		selfcheckState.mu.Unlock()
	})
	path := selfcheckCachePath(dir)
	requireReadonlyFIFO620(t, path, func() { _ = selfcheckCached(dir) })
	if selfcheckCached(dir) != nil {
		t.Error("管道不应成为可用自检结果")
	}
}

// 地址、连接和设备都来自临时目录或内存快照，避免真实接口查询。
func TestReadonlyStatus620Live(t *testing.T) {
	dir := t.TempDir()
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	hub := &CoreHub{}
	serverHubMap.Store(s, hub)
	hostConnSetupFakeHostEnv(t, dir)
	t.Setenv("HNC_CONNTRACK_PATH", filepath.Join(dir, "ct"))
	t.Setenv("HNC_CONNTRACK_ACCT_PATH", filepath.Join(dir, "acct"))
	ctState.mu.Lock()
	priorSnap, priorPrev, tried := ctState.snap, ctState.prev, ctState.acctTried
	ctState.snap, ctState.prev, ctState.acctTried = nil, nil, true
	ctState.mu.Unlock()
	t.Cleanup(func() {
		serverHubMap.Delete(s)
		rootShaperArbiterRegistry.Delete(s)
		simStores.Delete(dir)
		ctState.mu.Lock()
		ctState.snap, ctState.prev, ctState.acctTried = priorSnap, priorPrev, tried
		ctState.mu.Unlock()
	})
	check := func(stateOK, devicesOK, rulesOK bool) {
		t.Helper()
		hub.world.Store(&WorldSnapshot{GeneratedAt: time.Now().Unix(), GeneratedMonoNs: monoNowNs(), Live: VectorLiveSummary{HostFlows: 3}})
		w := httptest.NewRecorder()
		s.apiLive(w, httptest.NewRequest("GET", "/api/live", nil))
		var got map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["hotspot_state_available"] != stateOK || got["devices_available"] != devicesOK || got["rules_available"] != rulesOK || got["devices"] != nil || got["hotspot_active"] != false || got["host_flows"] != float64(3) {
			t.Errorf("摘要与来源不一致 %d %s", w.Code, w.Body.String())
		}
	}
	state := filepath.Join(dir, "run", "hnc_state")
	devices := filepath.Join(dir, "data", "devices.json")
	rules := filepath.Join(dir, "data", "rules.json")
	writeFileT(t, filepath.Join(dir, "module.prop"), "version=v6\nversionCode=6\n")
	writeFileT(t, filepath.Join(dir, "run", "service.path"), dir+"\n")
	check(false, false, false)
	writeFileT(t, state, "PENDING\n")
	writeFileT(t, devices, "{}")
	writeFileT(t, rules, `{"devices":{}}`)
	check(true, true, true)
	writeFileT(t, state, "ACTIVE:\n")
	writeFileT(t, devices, "null")
	check(false, false, true)
	writeFileT(t, state, "INACTIVE\n")
	writeFileT(t, devices, "{}")
	writeFileT(t, rules, `{"devices":[]}`)
	check(true, true, false)
}

func TestReadonlyStatus620Events(t *testing.T) {
	dir := t.TempDir()
	s := &server{hncDir: dir}
	defer simStores.Delete(dir)
	p := filepath.Join(dir, "data", "devices.json")
	writeFileT(t, p, `{}`)
	state := filepath.Join(dir, "run", "hnc_state")
	initial, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, state, "")
	before := sseConns.Load()
	// 虚拟时钟前进，不增加轮询，也不把模拟时间当作真实运行时长。
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// connect 刷出的瞬间开机状态完成，客户端仍应收到这次变化。
		var once sync.Once
		// 只观察已经 Flush 的字节。Wait 等待本轮阻塞，不能阻止下一轮
		// 心跳写同一缓冲，测试线程不得直接读取仍由处理器持有的 Body。
		recorder := httptest.NewRecorder()
		var published atomic.Value
		published.Store("")
		w := &readonlySSE620{ResponseRecorder: recorder, onFlush: func() {
			published.Store(recorder.Body.String())
			once.Do(func() {
				if err := os.WriteFile(state, []byte("IDLE"), 0600); err != nil {
					t.Error(err)
				}
			})
		}}
		go s.apiEvents(w, httptest.NewRequest("GET", "/api/events", nil).WithContext(ctx))
		synctest.Wait()
		check := func(devices, states int) {
			t.Helper()
			time.Sleep(6 * time.Second)
			synctest.Wait()
			out := published.Load().(string)
			if strings.Count(out, `"reason":"connect"`) != 1 || strings.Count(out, `"reason":"devices"`) != devices || strings.Count(out, `"reason":"state"`) != states {
				t.Fatalf("预期设备变化 %d 次，状态 %d 次，实际 %s", devices, states, out)
			}
		}
		check(0, 1)
		writeFileT(t, p+".new", `{}`)
		if err := os.Chtimes(p+".new", initial.ModTime(), initial.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, state, "PENDING\n")
		check(1, 2)
		if err := os.Rename(p, p+".saved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p+".saved", p); err != nil {
			t.Fatal(err)
		}
		check(2, 2)
		check(2, 2)
		if err := os.Rename(p+".saved", p); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, state, "ACTIVE:ap0\n")
		check(3, 3)
		cancel()
		synctest.Wait()
		if sseConns.Load() != before {
			t.Fatal("断开后 SSE 槽未释放")
		}
	})
}

func TestReadonlyStatus620Policy(t *testing.T) {
	c := &limitCtl{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
	p := filepath.Join(c.hncDir, "data", "devices.json")
	for _, cached := range []bool{false, true} {
		var available bool
		requireReadonlyFIFO620(t, p, func() { _, available = c.readDevices(cached, time.Now()) })
		if available {
			t.Fatal("异常设备表不应被当成空表")
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, p, "{}")
		if rows, ok := c.readDevices(cached, time.Now()); !ok || rows == nil || len(rows) != 0 {
			t.Fatalf("空设备表不可用 %+v %v", rows, ok)
		}
		if err := os.Rename(p, p+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p+".old", p); err != nil {
			t.Fatal(err)
		}
		if _, ok := c.readDevices(cached, time.Now()); ok {
			t.Fatal("策略读取了链接设备表")
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}
