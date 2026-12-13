package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// 用明确的并发屏障验证计算次数和释放。计数替身不接触 HTTP 或真实用户数据。
func TestSessionCheckSharing620(t *testing.T) {
	for _, success := range []bool{true, false} {
		name := "成功"
		if !success {
			name = "失败"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var c, other cookieChecks
				var count atomic.Int32
				key := sha256.Sum256([]byte("session A"))
				gate := make(chan struct{})
				compare := func() error {
					count.Add(1)
					<-gate
					if !success {
						return errSecretMismatch
					}
					return nil
				}
				results := make(chan error, 8)
				for i := 0; i < 8; i++ {
					go func() {
						cached, err := c.verify(t.Context(), key, "entry", "hash", compare)
						if cached {
							t.Error("等待者不能跳过状态刷新")
						}
						results <- err
					}()
				}
				synctest.Wait()
				if count.Load() != 1 || len(c.active) != 1 || len(results) != 0 {
					t.Errorf("首次比对次数 %d，在途 %d，提前完成 %d", count.Load(), len(c.active), len(results))
				}
				// 另一份存储、凭据、Hash 均不得阻塞在上述计算上。
				for i, probe := range []struct {
					state *cookieChecks
					key   [32]byte
					hash  string
				}{
					{&other, key, "hash"}, {&c, sha256.Sum256([]byte("session B")), "hash"}, {&c, key, "next"},
				} {
					called := false
					hit, err := probe.state.verify(t.Context(), probe.key, "entry", probe.hash, func() error { called = true; return errSecretMismatch })
					if hit || !called || err != errSecretMismatch {
						t.Errorf("独立计算 %d 复用了其他凭据", i)
					}
				}
				close(gate)
				for i := 0; i < 8; i++ {
					err := <-results
					if success && err != nil || !success && err != errSecretMismatch {
						t.Errorf("结果不一致 %v", err)
					}
				}
				if len(c.active) != 0 {
					t.Fatal("遗留在途校验")
				}
				hit, err := c.verify(t.Context(), key, "entry", "hash", func() error { count.Add(1); return nil })
				if err != nil || hit != success || count.Load() != map[bool]int32{true: 1, false: 2}[success] {
					t.Fatal("仅成功结果可缓存")
				}
				time.Sleep(verifyCacheTTL)
				hit, err = c.verify(t.Context(), key, "entry", "hash", func() error { return nil })
				if hit || err != nil {
					t.Fatal("到期未重算")
				}
			})
		})
	}
}

func TestSessionCheckResourceBound620(t *testing.T) {
	var c cookieChecks
	c.active = make(map[comparisonKey]*cookieComparison)
	for i := 0; i < verifyCacheMax; i++ {
		key := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		c.active[comparisonKey{key, "active"}] = &cookieComparison{done: make(chan struct{})}
	}
	key := sha256.Sum256([]byte("new"))
	called := false
	if _, err := c.verify(t.Context(), key, "entry", "active", func() error { called = true; return nil }); err != errSessionUnavailable || called || len(c.active) != verifyCacheMax {
		t.Fatal("超过预算仍分配校验")
	}
	delete(c.active, comparisonKey{sha256.Sum256([]byte{0, 0}), "active"})
	if _, err := c.verify(t.Context(), key, "entry", "active", func() error { return nil }); err != nil || len(c.active) != verifyCacheMax-1 {
		t.Fatal("预算释放后不能恢复")
	}
}

// 真实临时会话和实际中间件。只在本测试的存储中启动同一份比对，挂起到变更完成。
// synctest 控制等待顺序和时间，不据此测 CPU 占用或手机功耗。
func TestSessionChangesDuringVerification620(t *testing.T) {
	base, _ := sessionFixture(t)
	value, id, err := IssueToken(base.tokens, "本地回归", "")
	if err != nil {
		t.Fatal(err)
	}
	issued, _ := base.tokens.Get(id)
	_, secret, err := parseCookie(value)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte(value))
	for _, mode := range []string{"正常", "撤销", "CLI", "处理中", "换代", "换密钥", "硬过期", "删除", "损坏", "取消", "更新备注", "登出换代"} {
		t.Run(mode, func(t *testing.T) {
			s, path := sessionFixture(t)
			synctest.Test(t, func(t *testing.T) {
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				first := issued
				first.Created = time.Now().Unix() - 3600
				first.LastSeen = first.Created
				must(s.tokens.PutIfAbsent(id, first))
				reset := func(tok Token) {
					b, e := json.Marshal(tokensFile{Version: 1, Tokens: map[string]Token{id: tok}})
					must(e)
					must(writeFileAtomicWithPerm(path, b, 0600))
				}
				gate := make(chan struct{})
				verified := make(chan error, 1)
				go func() {
					_, e := s.tokens.checks.verify(t.Context(), key, id, first.Hash, func() error {
						<-gate
						return bcrypt.CompareHashAndPassword([]byte(first.Hash), []byte(secret))
					})
					verified <- e
				}()
				synctest.Wait()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				run := func(ctx context.Context) (int, bool, bool, string) {
					r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/whoami", nil)
					r.AddCookie(&http.Cookie{Name: CookieName, Value: value})
					w := httptest.NewRecorder()
					var entered bool
					var label string
					if mode == "登出换代" {
						r.Method, r.URL.Path = http.MethodPost, "/api/logout"
						s.handleLogout(w, r)
					} else {
						s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							entered = true
							label = r.Context().Value(ctxKeyToken).(Token).Label
							w.WriteHeader(204)
						})).ServeHTTP(w, r)
					}
					cleared := false
					for _, v := range w.Result().Cookies() {
						if v.Name == CookieName && v.MaxAge < 0 {
							cleared = true
						}
					}
					return w.Code, entered, cleared, label
				}
				var code int
				var entered, cleared bool
				var label string
				done := make(chan struct{})
				go func() { defer close(done); code, entered, cleared, label = run(ctx) }()
				synctest.Wait()
				select {
				case <-done:
					t.Error("校验尚未完成已放行或拒绝")
				default:
				}
				next := first
				want := http.StatusUnauthorized
				switch mode {
				case "正常":
					want = 204
				case "撤销":
					_, e := s.tokens.revoke([]string{id}, false)
					must(e)
				case "CLI", "处理中":
					queue := filepath.Join(s.hncDir, "run", "token_revoke.request")
					if mode == "处理中" {
						queue += ".working"
					}
					must(os.WriteFile(queue, []byte(id+"\n"), 0600))
				case "换代", "登出换代":
					next.Created++
					reset(next)
					if mode == "登出换代" {
						want = 200
					}
				case "换密钥":
					next.Hash = strings.Repeat("x", len(next.Hash))
					reset(next)
				case "硬过期":
					next.LastSeen = time.Now().Unix() - hardExpireSec - 1
					reset(next)
				case "更新备注":
					next.Label = "同步后的备注"
					reset(next)
					want = 204
				case "删除":
					must(os.Remove(path))
				case "损坏":
					must(os.WriteFile(path, []byte("{"), 0600))
					want = 503
				case "取消":
					cancel()
					synctest.Wait()
					select {
					case <-done:
					default:
						t.Error("取消者仍在等待")
					}
					want = 503
				}
				close(gate)
				must(<-verified)
				<-done
				if code != want || entered != (want == 204) || cleared != (want == 401 || mode == "登出换代") {
					t.Fatalf("响应 %d，进入处理器 %t，清 Cookie %t", code, entered, cleared)
				}
				current, exists := s.tokens.Get(id)
				switch mode {
				case "删除":
					if exists {
						t.Fatal("会话已删除")
					}
				case "CLI", "处理中", "撤销":
					if !exists || !current.Revoked || current.LastSeen != first.LastSeen {
						t.Fatal("撤销未生效或发生续期")
					}
				case "损坏":
					if code, ok, clear, _ := run(t.Context()); code != 503 || ok || clear {
						t.Fatal("重复请求绕过损坏状态")
					}
					reset(first)
					if code, ok, _, _ := run(t.Context()); code != 204 || !ok {
						t.Fatal("修复会话文件后无法恢复")
					}
				case "正常", "更新备注":
					if !exists || current.LastSeen != time.Now().Unix() || label != next.Label {
						t.Fatal("未返回最新会话或未续期")
					}
				default:
					if !exists || current != next {
						t.Fatal("错误改写会话")
					}
				}
			})
		})
	}
}

func TestLogoutDoesNotRevokeReplacement620(t *testing.T) {
	s, path := sessionFixture(t)
	old, _ := s.tokens.Get("sessionA")
	newer := old
	newer.Created++
	b, err := json.Marshal(tokensFile{Version: 1, Tokens: map[string]Token{"sessionA": newer}})
	if err != nil {
		t.Fatal(err)
	}
	if err = writeFileAtomicWithPerm(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	n, err := s.tokens.revokeMatching([]string{"sessionA"}, false, &old)
	if n != 0 || err != nil {
		t.Fatal("对新会话执行了旧会话登出")
	}
	if got, ok := NewTokensStore(path).Get("sessionA"); !ok || got != newer {
		t.Fatal("替换内容被修改")
	}
}

func TestSessionIndependentRetry620(t *testing.T) {
	s, path := sessionFixture(t)
	snapshot := s.tokens.Snapshot()
	old := snapshot["sessionB"]
	unblock := blockSessionWrites(t, path)
	if _, e := s.tokens.revoke([]string{"sessionA"}, false); e == nil {
		t.Fatal("A 撤销写入应失败")
	}
	newer := old
	newer.Created++
	snapshot["sessionB"] = newer
	b, err := json.Marshal(tokensFile{Version: 1, Tokens: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	if err = writeFileAtomicWithPerm(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.tokens.revokeMatching([]string{"sessionB"}, false, &old); err != nil || n != 0 {
		t.Errorf("B 已换代，不应报告 A 的保存失败，n=%d err=%v", n, err)
	}
	if n, err := s.tokens.revoke([]string{"unknown1"}, false); err != nil || n != 0 {
		t.Errorf("无关 ID 不应报告 A 的保存失败，n=%d err=%v", n, err)
	}
	checkRevocations(t, s.tokens, true, false)
	unblock()
	if err := s.tokens.FlushIfDirty(); err != nil {
		t.Fatal(err)
	}
	checkRevocations(t, NewTokensStore(path), true, false)
	if err := writeFileAtomicWithPerm(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.tokens.revokeMatching([]string{"sessionB"}, false, &newer); n != 0 || err != errSessionUnavailable {
		t.Errorf("提交时无法核实 B，n=%d err=%v", n, err)
	}
	checkRevocations(t, s.tokens, true, false)
}

func TestSessionQueueRecovery620(t *testing.T) {
	s, p := sessionFixture(t)
	value, id, err := IssueToken(s.tokens, "临时会话", "")
	if err != nil {
		t.Fatal(err)
	}
	if sessionRequest620(s, value, false).Code != 204 {
		t.Fatal("预热失败")
	}
	unblock := blockSessionWrites(t, p)
	q := filepath.Join(s.hncDir, "run", "token_revoke.request")
	writeFileT(t, q, "sessionA\n")
	for i := 0; i < 2; i++ {
		if w := sessionRequest620(s, value, false); w.Code != 503 || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Body.String(), "session_unavailable") {
			t.Fatalf("撤销队列无法确认时应返回可重试状态，实际 %d", w.Code)
		}
	}
	unblock()
	if err := s.tokens.FlushIfDirty(); err != nil {
		t.Fatal(err)
	}
	if code := sessionRequest620(s, value, false).Code; code != 204 {
		t.Fatalf("队列恢复后无关会话无法继续使用 %d", code)
	}
	reopened := NewTokensStore(p)
	checkRevocations(t, reopened, true, false)
	if tok, ok := reopened.Get(id); !ok || tok.Revoked {
		t.Fatal("正常会话被撤销")
	}
	if _, err := os.Lstat(q + ".working"); !os.IsNotExist(err) {
		t.Fatal("恢复后工作队列未清除")
	}
}

func sessionRequest620(s *server, value string, logout bool) *httptest.ResponseRecorder {
	method, path := http.MethodGet, "/api/whoami"
	if logout {
		method, path = http.MethodPost, "/api/logout"
	}
	r := httptest.NewRequest(method, path, nil)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: value})
	w := httptest.NewRecorder()
	if logout {
		s.handleLogout(w, r)
	} else {
		s.authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })).ServeHTTP(w, r)
	}
	return w
}

func TestSessionStoreRecovery620(t *testing.T) {
	base, _ := sessionFixture(t)
	value, id, err := IssueToken(base.tokens, "临时会话", "")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := base.tokens.Get(id)
	for _, mode := range []string{"文件损坏", "单条损坏", "撤销队列异常"} {
		t.Run(mode, func(t *testing.T) {
			s, p := sessionFixture(t)
			if err := s.tokens.PutIfAbsent(id, first); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if code := sessionRequest620(s, value, false).Code; code != 204 {
				t.Fatalf("预热 %d", code)
			}
			q := filepath.Join(s.hncDir, "run", "token_revoke.request.working")
			switch mode {
			case "文件损坏":
				err = writeFileAtomicWithPerm(p, []byte("{"), 0600)
			case "单条损坏":
				damaged := first
				damaged.Hash = first.Hash[:20]
				b, e := json.Marshal(tokensFile{Version: 1, Tokens: map[string]Token{id: damaged}})
				if e != nil {
					t.Fatal(e)
				}
				err = writeFileAtomicWithPerm(p, b, 0600)
			case "撤销队列异常":
				err = os.Mkdir(q, 0700)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, logout := range []bool{false, false, true} {
				w := sessionRequest620(s, value, logout)
				if w.Code != 503 || len(w.Result().Cookies()) != 0 || !strings.Contains(w.Body.String(), "session_unavailable") {
					t.Errorf("无法核验应保留会话重试，退出=%t，HTTP %d，清除=%t", logout, w.Code, len(w.Result().Cookies()) != 0)
				}
			}
			if mode == "撤销队列异常" {
				err = os.Remove(q)
			} else {
				err = writeFileAtomicWithPerm(p, original, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if code := sessionRequest620(s, value, false).Code; code != 204 {
				t.Fatalf("恢复后读回 %d", code)
			}
			if w := sessionRequest620(s, value, true); w.Code != 200 || !strings.Contains(w.Body.String(), "\"ok\":true") {
				t.Fatalf("重试登出 %d", w.Code)
			}
			if w := sessionRequest620(s, value, false); w.Code != 401 {
				t.Fatalf("退出后仍可用 %d", w.Code)
			}
		})
	}
}

func TestSessionRevokeReplay620(t *testing.T) {
	base, _ := sessionFixture(t)
	value, id, err := IssueToken(base.tokens, "临时会话", "")
	if err != nil {
		t.Fatal(err)
	}
	first, _ := base.tokens.Get(id)
	for _, mode := range []string{"登出同代", "登出换代", "登出换密钥", "管理员指定", "管理员全部", "登出后管理员指定"} {
		t.Run(mode, func(t *testing.T) {
			s, p := sessionFixture(t)
			if err := s.tokens.PutIfAbsent(id, first); err != nil {
				t.Fatal(err)
			}
			const history = "history1"
			old := first
			old.Revoked = true
			if err := s.tokens.PutIfAbsent(history, old); err != nil {
				t.Fatal(err)
			}
			unblock := blockSessionWrites(t, p)
			if strings.HasPrefix(mode, "管理员") {
				if _, e := s.tokens.revoke([]string{id}, mode == "管理员全部"); e == nil {
					t.Fatal("未报告存储失败")
				}
			} else {
				for i := 0; i < 2; i++ {
					w := sessionRequest620(s, value, true)
					if w.Code != 503 || !strings.Contains(w.Body.String(), "revoke_persist_failed") || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
						t.Errorf("撤销待保存，第 %d 次登出 HTTP %d", i+1, w.Code)
					}
				}
				if mode == "登出后管理员指定" {
					if _, e := s.tokens.revoke([]string{id}, false); e == nil {
						t.Fatal("管理员追加撤销也应报告存储失败")
					}
				}
			}
			if w := sessionRequest620(s, value, false); w.Code != 401 {
				t.Error("未在内存停用")
			}
			unblock()
			next := first
			next.Label = "保留新备注"
			if mode == "登出换密钥" {
				next.Hash = "different"
			} else if mode != "登出同代" {
				next.Created++
			}
			replaced := first
			replaced.Created++
			b, e := json.Marshal(tokensFile{Version: 1, Tokens: map[string]Token{id: next, history: replaced}})
			if e != nil {
				t.Fatal(e)
			}
			if err := writeFileAtomicWithPerm(p, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := s.tokens.SyncIfChanged(); err != nil {
				t.Fatal(err)
			}
			if err := s.tokens.FlushIfDirty(); err != nil {
				t.Fatal(err)
			}
			next.Revoked = mode == "登出同代" || strings.Contains(mode, "管理员")
			restored := NewTokensStore(p)
			if tok, ok := restored.Get(id); !ok || tok != next {
				t.Fatalf("撤销重试范围错误，实际 %t，预期 %t", tok.Revoked, next.Revoked)
			}
			if tok, ok := restored.Get(history); !ok || tok != replaced || s.tokens.pendingRevocation() {
				t.Fatal("历史撤销误伤新会话或遗留待持久化项")
			}
		})
	}
}
