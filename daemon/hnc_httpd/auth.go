// auth.go - Patch 2.a 鉴权核心
//
// 架构(按 v4_0_design_v2.1 §3.2):
//   Cookie 格式: hnc_token=<TokenID>.<Secret>
//   TokenID: 8 字节 random base64url (约 11 字符,非保密,审计可记)
//   Secret:  24 字节 random base64url (约 32 字符,永不存磁盘 / 永不 log)
//   签发: bcrypt(Secret, cost=10) 存 tokens[TokenID].hash
//   验证: 解析 TokenID → O(1) 查 tokens → 缓存命中或合并同一会话的 bcrypt 比对 → 复核会话
//
// 安全属性(Gemini v2 审查 1.1 核心):
//   - TokenID 未命中 tokens map → 立即返回 false,不碰 bcrypt(关闭 CPU DoS 向量)
//   - Secret 恒定长度 bcrypt,耗时不随 token 总数扩展
//   - 审计日志记 TokenID 前缀不泄 Secret

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	tokenIDBytes      = 8  // base64url encode 后约 11 字符
	tokenSecretBytes  = 24 // base64url encode 后约 32 字符
	bcryptCost        = 10 // ~100ms on x86_64,arm64 可能 200-300ms
	collisionRetryMax = 3  // TokenID 冲突重试上限(实际 2^64 空间几乎永不冲突)
)

// ErrBadCookieFormat 表示 cookie 不是合法的 TokenID.Secret 格式
var ErrBadCookieFormat = errors.New("malformed cookie")

// IssueToken 生成一对新的 TokenID+Secret,bcrypt hash 存入 store。
// 返回的 cookieValue 是拼接后的字符串,可直接放进 Set-Cookie 的 Value。
// 明文 Secret **不**返回给调用者之外的任何地方,不入 log。
//
// v2.a hotfix (Gemini 2.1): 用 PutIfAbsent 单锁原子原语,消除 TOCTOU 竞态。
// 之前 "RLock check + 无锁随机 + Lock put" 模式在两个并发协程碰到相同 TokenID 时
// 会相互覆盖。虽然 2^64 空间碰撞现实不发生,代码模型上的缺陷通过重试循环消除。
func IssueToken(store *TokensStore, label, ipHint string) (cookieValue string, tokenID string, err error) {
	// 1. 先生成 Secret + bcrypt(慢操作,不持锁)
	secret, err := randomBase64URL(tokenSecretBytes)
	if err != nil {
		return "", "", fmt.Errorf("generate Secret: %w", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcryptCost)
	if err != nil {
		return "", "", fmt.Errorf("bcrypt: %w", err)
	}

	// 2. 生成 TokenID + PutIfAbsent 重试
	//    2^64 空间实际不会碰撞,但代码模型允许最多 3 次重试
	now := time.Now().Unix()
	tok := Token{
		Hash:     string(hash),
		Created:  now,
		LastSeen: now,
		Label:    label,
		IPHint:   ipHint,
		Revoked:  false,
	}
	for i := 0; i < collisionRetryMax; i++ {
		tokenID, err = randomBase64URL(tokenIDBytes)
		if err != nil {
			return "", "", fmt.Errorf("generate TokenID: %w", err)
		}
		err = store.PutIfAbsent(tokenID, tok)
		if err == nil {
			// 成功
			return tokenID + "." + secret, tokenID, nil
		}
		if !errors.Is(err, ErrTokenIDCollision) {
			// 非冲突错误(比如磁盘写失败),立即返回不重试
			return "", "", fmt.Errorf("store put: %w", err)
		}
		// 冲突,重试
	}
	return "", "", fmt.Errorf("TokenID collision after %d retries (should be impossible with 2^64 space)", collisionRetryMax)
}

// randomBase64URL 生成 n 字节随机数据,用 base64 URL-safe 编码(无 padding)
// 8 字节 → 11 字符, 24 字节 → 32 字符
func randomBase64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// VerifyCookie 核对会话，不续期。HTTP 入口还要处理 CLI 撤销和请求取消。
func VerifyCookie(store *TokensStore, cookieValue string) (string, Token, error) {
	return store.verifyCookie(context.Background(), cookieValue, false, store.SyncIfChanged)
}

var (
	errSessionUnavailable = errors.New("session temporarily unavailable")
	errSecretMismatch     = errors.New("secret mismatch")
	errRevokePending      = errors.New("revoked session pending save")
)

// 共享的只有同一份凭据与同一散列的比对结果。每个请求在返回前分别检查会话，
// 慢路径结束后还要重新消费等待期间的撤销并同步磁盘。存储锁不跨越 bcrypt。
func (s *TokensStore) verifyCookie(ctx context.Context, value string, renew bool, refresh func() error) (string, Token, error) {
	id, secret, err := parseCookie(value)
	if err != nil {
		return "", Token{}, err
	}
	if ctx.Err() != nil || refresh() != nil {
		return "", Token{}, errSessionUnavailable
	}
	tok, err := s.currentSession(ctx, id, nil, false)
	if err != nil {
		return "", Token{}, err
	}
	digest := sha256.Sum256([]byte(value))
	cached, err := s.checks.verify(ctx, digest, id, tok.Hash, func() error {
		switch bcrypt.CompareHashAndPassword([]byte(tok.Hash), []byte(secret)) {
		case nil:
			return nil
		case bcrypt.ErrMismatchedHashAndPassword:
			return errSecretMismatch
		default:
			// 记录本身无法解析，不能据此清除浏览器的凭据。
			return errSessionUnavailable
		}
	})
	if ctx.Err() != nil {
		return "", Token{}, errSessionUnavailable
	}
	if err != nil {
		return "", Token{}, err
	}
	if !cached && refresh() != nil {
		return "", Token{}, errSessionUnavailable
	}
	current, err := s.currentSession(ctx, id, &tok, renew)
	if err != nil {
		return "", Token{}, err
	}
	// id 是请求 Cookie 的切片，避免上下文或审计记录长期引用整个字符串。
	return strings.Clone(id), current, nil
}

const verifyCacheTTL = 5 * time.Minute
const verifyCacheMax = 256

type verifyCacheEntry struct {
	tokenID string
	hash    string
	expires time.Time
}

type comparisonKey struct {
	digest [32]byte
	hash   string
}

type cookieComparison struct {
	done chan struct{}
	err  error
}

// 每个 TokensStore 独立持有，零值可用。缓存与正在计算的表均有上限。
// 不保留 Cookie 明文，不缓存失败。等待者可以独立退出，不创建后台 goroutine。
type cookieChecks struct {
	mu     sync.Mutex
	cache  map[[32]byte]verifyCacheEntry
	active map[comparisonKey]*cookieComparison
}

func (c *cookieChecks) hitLocked(key [32]byte, tokenID, hash string) bool {
	e, ok := c.cache[key]
	if !ok {
		return false
	}
	if !time.Now().Before(e.expires) || e.tokenID != tokenID || e.hash != hash {
		delete(c.cache, key)
		return false
	}
	return true
}

func (c *cookieChecks) putLocked(key [32]byte, tokenID, hash string) {
	if c.cache == nil || len(c.cache) >= verifyCacheMax {
		c.cache = make(map[[32]byte]verifyCacheEntry)
	}
	c.cache[key] = verifyCacheEntry{tokenID: strings.Clone(tokenID), hash: hash, expires: time.Now().Add(verifyCacheTTL)}
}

// 返回值 cached 仅表示直接命中已完成的缓存。参加在途校验的所有人都需重新同步。
func (c *cookieChecks) verify(ctx context.Context, key [32]byte, tokenID, hash string, compare func() error) (cached bool, err error) {
	c.mu.Lock()
	if ctx.Err() != nil {
		c.mu.Unlock()
		return false, errSessionUnavailable
	}
	if c.hitLocked(key, tokenID, hash) {
		c.mu.Unlock()
		return true, nil
	}
	k := comparisonKey{key, hash}
	if f := c.active[k]; f != nil {
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return false, errSessionUnavailable
		case <-f.done:
			return false, f.err
		}
	}
	if len(c.active) >= verifyCacheMax {
		c.mu.Unlock()
		return false, errSessionUnavailable
	}
	if c.active == nil {
		c.active = make(map[comparisonKey]*cookieComparison)
	}
	f := &cookieComparison{done: make(chan struct{}), err: errSessionUnavailable}
	c.active[k] = f
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		if f.err == nil {
			c.putLocked(key, tokenID, hash)
		}
		delete(c.active, k)
		close(f.done)
		c.mu.Unlock()
	}()
	f.err = compare()
	return false, f.err
}

// parseCookie 把 "TokenID.Secret" 拆开并做格式校验。
// 合法的 TokenID 和 Secret 都是 base64url 字符 [A-Za-z0-9_-]。
// 不允许空字符串、含 `.` 之外其他分隔符、长度异常。
//
// v2.a hotfix (Gemini 3.1): base64url RawURLEncoding 对固定字节数输入长度唯一:
//
//	8 字节 → 恰好 11 字符
//	24 字节 → 恰好 32 字符
//
// 改成严格等号,密码学代码的标准实践。
const (
	tokenIDLen = 11 // base64url(8 bytes) = 11 chars
	secretLen  = 32 // base64url(24 bytes) = 32 chars
)

func parseCookie(v string) (tokenID, secret string, err error) {
	// 1. 必须有且仅有 1 个 `.`
	i := strings.IndexByte(v, '.')
	if i < 0 || strings.IndexByte(v[i+1:], '.') >= 0 {
		return "", "", ErrBadCookieFormat
	}
	tokenID = v[:i]
	secret = v[i+1:]

	// 2. 严格长度校验
	if len(tokenID) != tokenIDLen {
		return "", "", ErrBadCookieFormat
	}
	if len(secret) != secretLen {
		return "", "", ErrBadCookieFormat
	}

	// 3. 字符集校验
	if !isBase64URLString(tokenID) || !isBase64URLString(secret) {
		return "", "", ErrBadCookieFormat
	}

	return tokenID, secret, nil
}

// isBase64URLString 检查字符串是否全部是 base64 URL-safe 字符集 [A-Za-z0-9_-]
func isBase64URLString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return len(s) > 0
}

// TokenIDLogPrefix 返回 TokenID 的前 8 字符用于日志。
// TokenID 本身不是秘密,但日志里只需要前缀做关联追踪即可。
func TokenIDLogPrefix(tokenID string) string {
	if len(tokenID) <= 8 {
		return tokenID
	}
	return tokenID[:8]
}
