// pair.go — Patch 2.b PIN pairing flow (v4_0_design_v2.1 §6)
//
// 流程:
//   1. 主人本机用 WebUI "生成配对码" → kexec 调 shell 写 $RUN/pair_pending
//      (三行文本: pin / session_id / expiry_unix),tmp+rename 原子写
//   2. 远端设备访问 https://<热点IP>:8443 → 未鉴权 → 302 /pair
//   3. /pair 页显示 6 位 PIN 输入框
//   4. 用户输入 PIN → POST /api/pair/verify (form-urlencoded)
//   5. 服务端: constant-time 比 PIN → 发 Set-Cookie hnc_token=... + 302 /app
//   6. 写 $RUN/pair_success.<session_id> (tmp+rename 原子写)
//      让主人本机 WebUI 感知到"配对成功"
//   7. rm pair_pending
//
// 只有两个 HTTP endpoint (GET /pair, POST /api/pair/verify)。
// 生成/查状态/取消都由主人本机 WebUI 通过 kexec 操作文件,不经 HTTP。
//
// 速率限制(v2.1 §5.1):
//   - unauthRateLimitMiddleware 包在外:每 IP 20 req/s token bucket
//   - handlePairVerify 内部: 5 次/10 分钟/IP → 锁 10 分钟起指数退避(封顶 4h), 全局 20 次/分钟;
//     同一配对码累计错 10 次作废; 失败审计 + auth_bruteforce 告警(v5.22, pair_guard.go)

package main

import (
	"bufio"
	"crypto/subtle"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func canonicalOriginHostPort(scheme, hostport string) string {
	hostport = strings.ToLower(strings.TrimSpace(hostport))
	if hostport == "" {
		return ""
	}
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return net.JoinHostPort(strings.TrimSuffix(h, "."), p)
	}
	defPort := ""
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		defPort = "80"
	case "https":
		defPort = "443"
	}
	cleanHost := strings.TrimSuffix(strings.Trim(hostport, "[]"), ".")
	if defPort == "" || cleanHost == "" {
		return hostport
	}
	return net.JoinHostPort(cleanHost, defPort)
}

// isCrossSiteFormRequest 拦截跨站表单请求(防跨站 PIN 配额耗尽与登出 CSRF):
//   - Sec-Fetch-Site 为 "cross-site" 直接拒绝;
//   - Origin 非空时, TLS 连接强制要求 Origin 为 https://, 且解析出的 host(含非默认端口)必须与当前请求 r.Host 一致;
//   - 无 Origin 且非 cross-site 的命令行工具/同源请求正常放行。
func isCrossSiteFormRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return true
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if r.TLS != nil {
		if scheme != "https" {
			return true
		}
	} else if scheme != "http" && scheme != "https" {
		return true
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" && r.URL != nil {
		reqHost = strings.TrimSpace(r.URL.Host)
	}
	if reqHost == "" {
		return true
	}
	if strings.EqualFold(u.Host, reqHost) {
		return false
	}
	reqScheme := scheme
	if r.TLS != nil {
		reqScheme = "https"
	}
	return canonicalOriginHostPort(scheme, u.Host) != canonicalOriginHostPort(reqScheme, reqHost)
}

// pairPending 从 $RUN/pair_pending 读出的配对记录
type pairPending struct {
	PIN       string
	SessionID string
	Expiry    int64 // Unix ts
}

// readPairPending 读 $RUN/pair_pending 三行文本
// 容错: 文件不存在 / 格式错误 / 过期,返回不同的 error 让调用者决定响应码
func readPairPending(hncDir string) (*pairPending, error) {
	path := filepath.Join(hncDir, "run", "pair_pending")
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("no active pairing") // 让 handler 返 400
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	var lines []string
	for sc.Scan() {
		lines = append(lines, strings.TrimSpace(sc.Text()))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read pair_pending: %w", err)
	}
	if len(lines) < 3 {
		return nil, fmt.Errorf("malformed pair_pending (need 3 lines)")
	}

	pin := lines[0]
	sid := lines[1]
	expiryStr := lines[2]

	// PIN 基本校验(6 位数字)
	if len(pin) != 6 {
		return nil, fmt.Errorf("malformed pair_pending (bad pin len)")
	}
	for _, c := range pin {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("malformed pair_pending (non-digit pin)")
		}
	}

	// session_id 格式校验
	if !isPairSessionID(sid) {
		return nil, fmt.Errorf("malformed pair_pending (bad sid)")
	}

	expiry, err := strconv.ParseInt(expiryStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("malformed pair_pending (bad expiry)")
	}

	now := time.Now().Unix()
	// v5.22: expiry 上界校验。pair_gen.sh 只写 now+120; 远超的 expiry(手改 / 时钟
	// 回拨后旧文件 / 写坏)会让一个 6 位 PIN 长期有效, 爆破窗口无界 —— 作废。
	if expiry-now > pairMaxValiditySec {
		// 严禁在未鉴权无锁读路径按路径 Remove(会 TOCTOU 误删主人刚 tmp+rename 生成的新配对码)
		return nil, fmt.Errorf("malformed pair_pending (expiry too far in future)")
	}
	if now >= expiry {
		return nil, fmt.Errorf("pairing expired")
	}

	return &pairPending{PIN: pin, SessionID: sid, Expiry: expiry}, nil
}

// isPairSessionID 校验 session_id 格式: 8-64 字符 base64url-like
// (防路径穿越: 文件名用 pair_success.<sid> 所以必须严格)
func isPairSessionID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// handlePair 返回 GET /pair 页面
func (s *server) handlePair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pairHTML)
}

// handlePairVerify 处理 POST /api/pair/verify
// form body: pin=<6 digits>
//
// rc30.12.33 (P0.2): 修复 PIN 限流并发窗口.
// 旧流程: CheckPinVerify(只读 check) → 释放锁 → 解析 body / 读 pending /
//
//	constant-time 比对 → 失败再 RegisterPinFail. 同一 IP 并发 N 个
//	错误请求都能通过 Check 进入比对, 实际尝试数可达 5+(N-1).
//
// 新流程: 入口先用 CheckPinVerify 短路检查"是否已锁定"(避免对已锁的 IP 还
//
//	读 body 浪费); 真正进入 PIN 比对前用 ConsumePinAttempt 原子占用
//	一次名额. 占用成功→比对; 占用失败→已用满, 返回 429.
//	PIN 比对成功 → ResetPin; 比对失败 → 名额已扣, 直接返回 wrong pin.
func (s *server) handlePairVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if isCrossSiteFormRequest(r) {
		writePairError(w, http.StatusForbidden, "cross-site request forbidden")
		return
	}

	ip := ipOnly(r.RemoteAddr)

	// 入口短路: 如果 IP 已被锁定, 不浪费 body 读取
	allowed, retry := s.limiter.CheckPinVerify(ip)
	if !allowed {
		w.Header().Set("Retry-After", int64ToStr(retry))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"too many pin attempts","locked_for_sec":` +
			int64ToStr(retry) + `}`))
		return
	}

	// rc2 修 G7: 4KB 上限, 防止 malicious client 喂大 body 耗内存
	//          PIN 验证只用 pin= 字段 (6 位数字), 4KB 远远够
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		writePairError(w, http.StatusBadRequest, "bad form")
		return
	}
	submitted := r.FormValue("pin")
	if len(submitted) != 6 {
		// 格式错也消费一次名额: 防御 "用错误格式探测限流状态"
		_, _, rem := s.consumePinAttemptAudited(ip)
		s.pairRecordFailure(ip, "", "bad pin format")
		writePairErrorWithRem(w, http.StatusBadRequest, "bad pin format", rem)
		return
	}
	for _, c := range submitted {
		if c < '0' || c > '9' {
			_, _, rem := s.consumePinAttemptAudited(ip)
			s.pairRecordFailure(ip, "", "bad pin format")
			writePairErrorWithRem(w, http.StatusBadRequest, "bad pin format", rem)
			return
		}
	}

	// rc30.12.33 (P0.2) + v6 安全加固: 先原子占用/扣减限流配额再读取 pair_pending,
	// 防止无活动配对时零惩罚无限轮询探测配对窗口开启瞬间, 以及并发探针瞬间烧码。
	consumed, consumedRetry, remaining := s.consumePinAttemptAudited(ip)
	if !consumed {
		w.Header().Set("Retry-After", int64ToStr(consumedRetry))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"too many pin attempts","locked_for_sec":` +
			int64ToStr(consumedRetry) + `}`))
		return
	}

	pending, err := readPairPending(s.hncDir)
	if err != nil {
		// 无活动配对 / 已过期 / 文件损坏
		msg := err.Error()
		status := http.StatusBadRequest
		if strings.Contains(msg, "expired") {
			status = http.StatusGone // 410 语义更准
		}
		writePairErrorWithRem(w, status, msg, remaining)
		return
	}

	// constant-time 比较 PIN 防 timing attack.
	// 名额已经在上一步扣过 — 这里只决定 ResetPin (成功) 还是 wrong pin (失败).
	if subtle.ConstantTimeCompare([]byte(submitted), []byte(pending.PIN)) != 1 {
		// v5.22: 审计 + 同一配对码累计错误熔断(pair_guard.go)
		if s.pairRecordFailure(ip, pending.SessionID, "wrong pin") {
			writePairError(w, http.StatusGone, "pairing code invalidated after too many wrong attempts")
			return
		}
		writePairErrorWithRem(w, http.StatusBadRequest, "wrong pin", remaining)
		return
	}

	// PIN 对了, 清空计数 (避免下一次正常配对受历史失败影响)
	s.limiter.ResetPin(ip)

	// v5.11: 先原子"认领"一次性 PIN, 再发 token。旧流程在读 pending 与下方
	// Remove 之间隔着 IssueToken 的 bcrypt(arm64 上 100-300ms), 同一 PIN 的
	// 两个并发正确请求都能通过 → 签出两个 token, 一次性 PIN 契约失效。
	// rename 是原子的: 并发者中只有一个能把 pair_pending 挪走, 其余拿到
	// ENOENT, 按"无活动配对"处理。非 ENOENT 的 rename 失败(权限等)退回旧
	// 路径(下方 Remove + truncate 兜底), 不阻断合法配对。
	pendingPath := filepath.Join(s.hncDir, "run", "pair_pending")
	claimedPath := pendingPath + ".claimed"
	claimedByRename := false
	if err := os.Rename(pendingPath, claimedPath); err != nil {
		if os.IsNotExist(err) {
			writePairError(w, http.StatusBadRequest, "no active pairing")
			return
		}
		log.Printf("WARN: pair_pending claim rename failed: %v (falling back to remove)", err)
	} else {
		claimedByRename = true
		defer os.Remove(claimedPath)
	}

	// PIN 对!颁发 token
	label := labelFromUA(r.UserAgent())
	cookieValue, tokenID, err := IssueToken(s.tokens, label, ip)
	if err != nil {
		log.Printf("IssueToken error: %v", err)
		writePairError(w, http.StatusInternalServerError, "token issue failed")
		return
	}

	s.pairRecordSuccess(ip, pending.SessionID, tokenID)

	// 写 pair_success marker 让本机 WebUI 感知
	if err := writePairSuccess(s.hncDir, pending.SessionID, tokenID, label); err != nil {
		log.Printf("writePairSuccess warn: %v", err)
		// 不阻止用户登入,只是本机 UI 少了通知
	}

	// 仅当上方 os.Rename 未认领成功(降级分支)时才按路径删除/截断 pendingPath,
	// 严禁在已认领情况下二次 os.Remove(pendingPath), 避免慢速 bcrypt 期间误删主人刚生成的新配对码。
	if !claimedByRename {
		if err := os.Remove(pendingPath); err != nil && !os.IsNotExist(err) {
			log.Printf("WARN: pair_pending remove failed (PIN replay risk): %v, attempting truncate", err)
			if tErr := os.WriteFile(pendingPath, []byte(""), 0600); tErr != nil {
				log.Printf("CRIT: pair_pending truncate also failed: %v · subsequent PINs may replay until next genPair", tErr)
			}
		}
	}

	// 清 rate limit 计数
	s.limiter.ResetPin(ip)

	http.SetCookie(w, issuedCookieForReq(r, cookieValue))
	// 302 到首页(dashboard 会用 cookie 走 authMiddleware 进入)
	http.Redirect(w, r, "/", http.StatusFound)
}

// writePairError 统一错误响应(form 提交用 JSON,方便前端提示)
func writePairError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// 手工 json 避免依赖,msg 已经在我们控制下
	escaped := strings.ReplaceAll(msg, `"`, `\"`)
	_, _ = w.Write([]byte(`{"error":"` + escaped + `"}`))
}

// v4.0 Patch 2.d: 带剩余尝试次数的错误响应
// 前端用这个提示"还有 N 次机会"
func writePairErrorWithRem(w http.ResponseWriter, status int, msg string, remaining int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	escaped := strings.ReplaceAll(msg, `"`, `\"`)
	_, _ = w.Write([]byte(`{"error":"` + escaped + `","attempts_remaining":` + int64ToStr(int64(remaining)) + `}`))
}

// writePairSuccess 把配对结果写到 $RUN/pair_success.<sid>
// 本机 WebUI 轮询这个文件感知"有新设备配对成功"
// tmp + rename 原子写
// rc3.1.14 修 P2 (review §资源泄漏): 顺手清理 60 分钟以前的 pair_success.* 残留.
// 之前依赖 pair_gen.sh 触发清理, 但用户如果配对一次后再不配对, 旧文件永留.
func writePairSuccess(hncDir, sid, tokenID, label string) error {
	runDir := filepath.Join(hncDir, "run")
	tmp := filepath.Join(runDir, "pair_success.tmp")
	final := filepath.Join(runDir, "pair_success."+sid)

	// 顺手 GC 旧 pair_success.* 残留 (>60min, 含上次异常中断遗留的陈旧 pair_success.tmp)
	cutoff := time.Now().Add(-60 * time.Minute)
	if entries, err := os.ReadDir(runDir); err == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasPrefix(name, "pair_success.") {
				continue
			}
			full := filepath.Join(runDir, name)
			if info, err := ent.Info(); err == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(full)
			}
		}
	}

	// 三行: token_id / label / now_unix
	body := fmt.Sprintf("%s\n%s\n%d\n", tokenID,
		strings.ReplaceAll(label, "\n", " "), // 防换行注入
		time.Now().Unix())
	if err := os.WriteFile(tmp, []byte(body), 0600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// labelFromUA 从 User-Agent 猜一个可读设备名
// 只用于审计日志展示,不作安全判断
func labelFromUA(ua string) string {
	if ua == "" {
		return "Unknown Device"
	}
	uaLow := strings.ToLower(ua)

	browser := "Browser"
	switch {
	case strings.Contains(uaLow, "edg/"):
		browser = "Edge"
	case strings.Contains(uaLow, "chrome/") && !strings.Contains(uaLow, "edg/"):
		browser = "Chrome"
	case strings.Contains(uaLow, "firefox/"):
		browser = "Firefox"
	case strings.Contains(uaLow, "safari/") && !strings.Contains(uaLow, "chrome/"):
		browser = "Safari"
	}

	os := "Unknown"
	switch {
	case strings.Contains(uaLow, "iphone"):
		os = "iPhone"
	case strings.Contains(uaLow, "ipad"):
		os = "iPad"
	case strings.Contains(uaLow, "android"):
		os = "Android"
	case strings.Contains(uaLow, "windows"):
		os = "Windows"
	case strings.Contains(uaLow, "mac os x") || strings.Contains(uaLow, "macintosh"):
		os = "Mac"
	case strings.Contains(uaLow, "linux"):
		os = "Linux"
	}

	label := browser + " on " + os
	if len(label) > 64 {
		label = label[:64]
	}
	return label
}

// handleLogout 处理 POST /api/logout
//
// rc30.12.30 (P0.1): 自己解 cookie + VerifyCookie + revoke, 不依赖 authMiddleware ctx.
//
// 之前的实现假设 authMiddleware 已 inject ctxKeyTokenID, 但 /api/logout 在 isPublicPath
// 里, middleware 早期就 next.ServeHTTP 跳过验证不会 inject. 结果 tidVal 永远 nil,
// revoke 那段死代码永不执行, 只清浏览器 cookie. cookie 被偷过的攻击者照样能用
// server-side token 直到 60 天硬过期. 这是 GPT 三审 P0.
//
// 设计选择: 仍保留 /api/logout 在 isPublicPath 而非走 auth middleware. 因为 logout
// 应是 idempotent — cookie 过期/无效场景也应返回 200, 不应让用户在"我都要登出了"
// 时还看到 401. 服务端自己读 cookie, 有效就 revoke, 无效就只清浏览器 cookie. 无论
// 何种情况都清浏览器 cookie，撤销未落盘时返回 503。
func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if isCrossSiteFormRequest(r) {
		writePairError(w, http.StatusForbidden, "cross-site request forbidden")
		return
	}

	// 自己解 cookie. cookie 不存在或无效都 fall-through 到清浏览器 cookie + 200.
	cookie, err := r.Cookie(CookieName)
	if err == nil && cookie != nil && cookie.Value != "" {
		tokenID, verified, verr := s.tokens.verifyCookie(r.Context(), cookie.Value, false, s.syncRemoteSessions)
		if verr == errSessionUnavailable {
			http.SetCookie(w, clearCookieForReq(r))
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "revoke_persist_failed", "detail": revokeFailureDetail})
			return
		}
		if verr == nil && tokenID != "" {
			if _, err := s.tokens.revokeMatching([]string{tokenID}, false, &verified); err != nil {
				log.Printf("logout: save failed: %v", err)
				http.SetCookie(w, clearCookieForReq(r))
				writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "revoke_persist_failed", "detail": revokeFailureDetail})
				return
			} else {
				log.Printf("logout: revoked tid=%s", TokenIDLogPrefix(tokenID))
			}
		} else if verr != nil {
			log.Printf("logout: cookie present but verify failed (%v), still clearing", verr)
		}
	}

	http.SetCookie(w, clearCookieForReq(r))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}
