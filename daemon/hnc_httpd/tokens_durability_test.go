package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// 全部凭据由测试在临时目录内部签发或模拟，HTTP 只用内存记录器。
func sessionFixture(t *testing.T) (*server, string) {
	t.Helper()
	d := t.TempDir()
	if err := os.Mkdir(filepath.Join(d, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "data", "remote_tokens.json")
	s := &server{hncDir: d, tokens: NewTokensStore(p)}
	for _, id := range []string{"sessionA", "sessionB"} {
		if err := s.tokens.PutIfAbsent(id, Token{Label: "临时会话"}); err != nil {
			t.Fatal(err)
		}
	}
	return s, p
}

func blockSessionWrites(t *testing.T, p string) func() {
	t.Helper()
	if err := os.Mkdir(p+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(p + ".tmp"); err != nil {
			t.Fatal(err)
		}
	}
}

func checkRevocations(t *testing.T, store *TokensStore, a, b bool) {
	t.Helper()
	for id, want := range map[string]bool{"sessionA": a, "sessionB": b} {
		if tok, ok := store.Get(id); !ok || tok.Revoked != want {
			t.Fatalf("%s 存在=%t 撤销=%t 预期=%t", id, ok, tok.Revoked, want)
		}
	}
}

func TestTokenRevokeWriteFailure(t *testing.T) {
	for _, mode := range []string{"action", "cli", "all", "queued"} {
		t.Run(mode, func(t *testing.T) {
			s, p := sessionFixture(t)
			unblock := blockSessionWrites(t, p)
			marker := filepath.Join(s.hncDir, "run", "token_revoke.request")
			if mode == "action" {
				r := actionPairRevoke(s, map[string]string{"token": "sessionA"})
				if r.OK || r.Error != "revoke_persist_failed" || r.Detail == "" {
					t.Fatalf("磁盘失败误报成功 %+v", r)
				}
			} else {
				line := "sessionA\n"
				if mode == "all" {
					line = "ALL\n"
				}
				writeFileT(t, marker, line)
				s.consumeTokenRevokeRequests("request")
				if b, e := os.ReadFile(marker + ".working"); e != nil || string(b) != line {
					t.Fatal("丢失待重试的撤销批次", e)
				}
				if mode == "queued" {
					writeFileT(t, marker, "sessionB\n")
					s.consumeTokenRevokeRequests("request")
					if b, e := os.ReadFile(marker + ".working"); e != nil || string(b) != line {
						t.Fatal("新批次覆盖了未提交的旧批次", e)
					}
				}
			}
			both := mode == "all" || mode == "queued"
			checkRevocations(t, s.tokens, true, both)
			checkRevocations(t, NewTokensStore(p), false, false)
			unblock()
			if mode == "action" {
				if r := actionPairRevoke(s, map[string]string{"token": "sessionA"}); !r.OK {
					t.Fatal(r)
				}
			} else {
				// 模拟进程异常退出，启动时只剩文件和未完成请求。
				s = &server{hncDir: s.hncDir, tokens: NewTokensStore(p)}
				s.consumeTokenRevokeRequests("startup")
				for _, name := range []string{marker, marker + ".working"} {
					if _, err := os.Lstat(name); !os.IsNotExist(err) {
						t.Fatal("成功后未清理撤销队列", name, err)
					}
				}
			}
			checkRevocations(t, NewTokensStore(p), true, both)
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0600 {
				t.Fatal("会话文件权限异常", err)
			}
		})
	}
}

func TestTokenLogoutFailedSave(t *testing.T) {
	s, p := sessionFixture(t)
	value, id, err := IssueToken(s.tokens, "本地测试", "")
	if err != nil {
		t.Fatal(err)
	}
	unblock := blockSessionWrites(t, p)
	req := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	req.AddCookie(&http.Cookie{Name: CookieName, Value: value})
	w := httptest.NewRecorder()
	s.handleLogout(w, req)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "revoke_persist_failed") {
		t.Fatalf("注销必须明确未落盘 %d %s", w.Code, w.Body.String())
	}
	if cookies := w.Result().Cookies(); len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatal("本机 cookie 没有清除")
	}
	if tok, ok := s.tokens.Get(id); !ok || !tok.Revoked {
		t.Fatal("当前进程仍接受已退出的会话")
	}
	unblock()
	if err := s.tokens.FlushIfDirty(); err != nil {
		t.Fatal(err)
	}
	if tok, ok := NewTokensStore(p).Get(id); !ok || !tok.Revoked {
		t.Fatal("重试未保存")
	}
}

func TestTokenQueueNoTruncation(t *testing.T) {
	s, _ := sessionFixture(t)
	marker := filepath.Join(s.hncDir, "run", "token_revoke.request")
	raw := strings.Repeat("\n", 64<<10) + "ALL\n"
	writeFileT(t, marker, raw)
	s.consumeTokenRevokeRequests("test")
	if b, e := os.ReadFile(marker + ".working"); e != nil || string(b) != raw {
		t.Fatal("过长请求被截断后移除", e)
	}
}

func TestTokenRetryPreservesExternalChanges(t *testing.T) {
	s, p := sessionFixture(t)
	unblock := blockSessionWrites(t, p)
	if _, err := s.tokens.revoke([]string{"sessionA"}, false); err == nil {
		t.Fatal("写盘阻塞未上报")
	}
	unblock()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	replacement := bytes.ReplaceAll(raw, []byte("临时会话"), []byte("新的名称"))
	if len(raw) != len(replacement) || bytes.Equal(raw, replacement) {
		t.Fatal("测试期望替换后字节数相同")
	}
	tmp := p + ".replaced"
	writeFileT(t, tmp, string(replacement))
	if err := os.Chtimes(tmp, st.ModTime(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}
	if err := s.tokens.SyncIfChanged(); err != nil {
		t.Fatal(err)
	}
	checkRevocations(t, s.tokens, true, false)
	if err := s.tokens.FlushIfDirty(); err != nil {
		t.Fatal(err)
	}
	fresh := NewTokensStore(p)
	checkRevocations(t, fresh, true, false)
	if tok, _ := fresh.Get("sessionB"); tok.Label != "新的名称" {
		t.Fatal("相同长度和时间的修复被旧快照覆盖")
	}
}

func TestTokenCorruptionAndTemporarySymlink(t *testing.T) {
	s, p := sessionFixture(t)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	writeFileT(t, p, "{")
	if r := actionPairRevoke(s, map[string]string{"token": "sessionA"}); r.OK {
		t.Fatal("损坏文件被视作撤销成功")
	}
	if b, _ := os.ReadFile(p); string(b) != "{" {
		t.Fatal("损坏现场被覆盖")
	}
	checkRevocations(t, s.tokens, true, false)
	writeFileT(t, p, string(raw))
	other := p + ".other"
	writeFileT(t, other, "keep")
	if err := os.Symlink(other, p+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := s.tokens.FlushIfDirty(); err == nil {
		t.Fatal("会话临时路径链接应拒绝")
	}
	if b, _ := os.ReadFile(other); string(b) != "keep" {
		t.Fatal("修改了链接所指文件")
	}
	if err := os.Remove(p + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := s.tokens.FlushIfDirty(); err != nil {
		t.Fatal(err)
	}
	checkRevocations(t, NewTokensStore(p), true, false)
}

func TestTokenConcurrentConsumption(t *testing.T) {
	s, p := sessionFixture(t)
	marker := filepath.Join(s.hncDir, "run", "token_revoke.request")
	writeFileT(t, marker, "sessionA\nsessionB\nsessionA\n")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.consumeTokenRevokeRequests("request")
			if err := s.tokens.SyncIfChanged(); err != nil {
				t.Error(err)
			}
			if err := s.tokens.FlushIfDirty(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	raw, err := os.ReadFile(p)
	if err != nil || !json.Valid(raw) {
		t.Fatal("并发消费后磁盘无效", err)
	}
	checkRevocations(t, NewTokensStore(p), true, true)
}
