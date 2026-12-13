// tokens.go - remote_tokens.json 读写与内存 Map 维护
//
// Patch 2.a 核心数据结构(按 v4_0_design_v2.1 §3.1):
//   tokens.json 是 Map by TokenID,不是数组
//   Map 结构的好处: 并发撤销安全、O(1) 查找
//
// 运行中只有 httpd 写入。CLI 撤销通过 run/token_revoke.request
// 转交，撤销必须先在内存生效，写入失败时保留请求并向调用方报错。

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Token 对应 tokens.json 里 tokens[<TokenID>] 的 value
type Token struct {
	Hash     string `json:"hash"`      // bcrypt(Secret, cost=10)
	Created  int64  `json:"created"`   // Unix ts,首次签发
	LastSeen int64  `json:"last_seen"` // Unix ts,最后一次成功验证
	Label    string `json:"label"`     // "Chrome on Mac" 等,User-Agent 启发式
	IPHint   string `json:"ip_hint"`   // 配对时的 remote IP,不参与鉴权
	Revoked  bool   `json:"revoked"`   // 撤销后 true,保留记录作审计
}

// tokensFile 是 tokens.json 的顶层 JSON 结构
type tokensFile struct {
	Version int              `json:"version"`
	Tokens  map[string]Token `json:"tokens"`
}

// 管理员按 ID 撤销（零值），浏览器登出只作用于核验过的那一代。
// 单独跟踪尚未保存的撤销，不能把历史审计记录当成待重试操作。
type revokeTarget struct {
	exact   bool
	created int64
	hash    string
}

func (r revokeTarget) matches(t Token) bool {
	return !r.exact || r.created == t.Created && r.hash == t.Hash
}

// TokensStore 是内存中的 tokens 状态。支持 stat/mtime 同步。
//
// v5.9.0 单写者模型: 本进程(httpd)是 remote_tokens.json 唯一的运行期写者。
// shell 侧的撤销(json_set.sh token_revoke/_all)不再直改文件,而是追加
// run/token_revoke.request,由 httpd 消费后合并落盘
// (见 server.go consumeTokenRevokeRequests)。因此 rc3.1.13.2/rc3.1.33
// 时代的双向 merge + dirty 集合缝合被整体删除。
// reload/SyncIfChanged 保留为防御:json_doctor.sh 可能从备份整文件恢复
// tokens.json,用户也可能手工修复 —— 这些是"整文件替换"而非并发字段写,
// mtime 同步足以吸收。
type TokensStore struct {
	checks        cookieChecks // 每份存储独立，校验期间不持会话文件锁
	path          string       // tokens.json 的绝对路径
	mu            sync.RWMutex
	tokens        map[string]Token
	dirty         bool        // v5.12: 内存有未落盘的变化; SaveLoop 只在 dirty 时写盘(此前每 30s 无条件全量重写, 闪存写放大)
	lastFile      os.FileInfo // 同纳秒、同长度的原子替换也要识别
	diskIssue     error       // 解析失败保留内存，不用旧快照覆盖损坏文件
	revokePending map[string]revokeTarget
}

// NewTokensStore 创建 store。首次会尝试从磁盘 load;文件不存在视为空 store,不报错。
// path 一般是 $HNC_DIR/data/remote_tokens.json
func NewTokensStore(path string) *TokensStore {
	s := &TokensStore{
		path:   path,
		tokens: make(map[string]Token),
	}
	_ = s.SyncIfChanged() // 首次读取失败则保持空
	return s
}

func sameTokenFile(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// 持写锁重新检查文件身份，避免并发签发或撤销之后将旧快照换回内存。
// 同一份损坏内容只报一次解析错误，后续写入仍须检查 diskIssue。
func (s *TokensStore) reloadLocked() error {
	for attempt := 0; attempt < 3; attempt++ {
		st, err := os.Lstat(s.path)
		if os.IsNotExist(err) {
			if s.lastFile != nil || s.diskIssue != nil {
				s.tokens = make(map[string]Token)
				s.dirty, s.revokePending = false, nil
				s.lastFile, s.diskIssue = nil, nil
			}
			return nil
		}
		if err != nil {
			return err
		}
		if sameTokenFile(s.lastFile, st) {
			return nil
		}
		if !st.Mode().IsRegular() {
			return errors.New("会话文件类型异常")
		}
		data, _, err := readBackupRegular(s.path, st.Size())
		if err != nil {
			return err
		}
		after, err := os.Lstat(s.path)
		if err != nil || !sameTokenFile(st, after) {
			continue
		}
		var tf tokensFile
		s.lastFile = after
		if err := json.Unmarshal(data, &tf); err != nil || tf.Tokens == nil {
			s.diskIssue = errors.New("会话文件损坏，请先修复")
			return s.diskIssue
		}
		for id, target := range s.revokePending {
			cur, ok := tf.Tokens[id]
			if !ok || !target.matches(cur) {
				delete(s.revokePending, id)
				continue
			}
			cur.Revoked = true
			tf.Tokens[id] = cur
		}
		// 整文件替换已覆盖旧快照的 last_seen 等变化，只重放仍适用的撤销。
		s.dirty = len(s.revokePending) != 0
		s.tokens, s.diskIssue = tf.Tokens, nil
		return nil
	}
	return errors.New("会话文件在读取时持续变化")
}

// SyncIfChanged 每次请求只检查文件元数据。整文件替换或删除需在锁内复核。
func (s *TokensStore) SyncIfChanged() error {
	st, err := os.Lstat(s.path)
	s.mu.RLock()
	stable := err == nil && sameTokenFile(s.lastFile, st) || os.IsNotExist(err) && s.lastFile == nil && s.diskIssue == nil
	s.mu.RUnlock()
	if stable {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloadLocked()
}

// Get 按 TokenID 查 token。返回 (token, exists)。
// 会持 RLock,不会导致 reload。调用者应先调 SyncIfChanged。
func (s *TokensStore) Get(tokenID string) (Token, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.tokens[tokenID]
	return t, ok
}

func sameSession(a, b Token) bool {
	return a.Created == b.Created && a.Hash == b.Hash
}

// 首次读取与比对结束时共用校验。续期和最后一次检查在同一临界区内完成。
func (s *TokensStore) currentSession(ctx context.Context, id string, expected *Token, renew bool) (Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || s.diskIssue != nil {
		return Token{}, errSessionUnavailable
	}
	t, ok := s.tokens[id]
	if !ok || expected != nil && !sameSession(t, *expected) {
		return Token{}, errors.New("unknown token")
	}
	if t.Revoked {
		if _, pending := s.revokePending[id]; pending {
			return Token{}, errRevokePending
		}
		return Token{}, errors.New("token revoked")
	}
	now := time.Now().Unix()
	if t.LastSeen > 0 && now-t.LastSeen > hardExpireSec {
		return Token{}, errors.New("token hard expired")
	}
	if renew {
		t = s.updateLastSeenLocked(id, t, now)
	}
	return t, nil
}

// 硬过期相关常量
// rc3.1.14 抽 const (review P3): 之前 hardExpireSec=60d 跟 Prune 内
// hardExpire=90d 各写一处, 关系靠肉眼读. 实际语义:
//   - hardExpireSec 后无 last_seen, middleware 拒绝鉴权
//   - 保留窗口的 token 记录给审计 (revokedExpire 配合)
//   - hardExpirePruneSec 后 prune 物理删除
//
// M-1 安全加固 (回移自 5.9.91 分叉): 60d → 14d。移动热点设备丢失/被盗场景下,
// 缩短 token 有效窗口可降低未授权访问风险; 14 天不活跃即需重新配对。
const (
	hardExpireSec      = 14 * 86400 // middleware 拒绝鉴权门槛 (14 天, 移动热点安全加固)
	hardExpirePruneSec = 30 * 86400 // 物理删除门槛 (含 ~16 天审计窗口)
	revokedExpireSec   = 16 * 86400 // 撤销后保留多久才 prune (与审计窗口对齐)
)

// saveAtomicLocked 把内存 tokens 全量序列化写回磁盘。tmp + chmod 0600 +
// rename 原子发布。
//
// v5.9.0 单写者声明: 本进程是 remote_tokens.json 唯一的运行期写者(shell
// 撤销已改走 run/token_revoke.request marker,由本进程消费),因此这里
// 不再需要 rc3.1.13.2 的正向 merge、rc3.1.33 的反向 merge 与 dirty 集合
// —— 那套缝合历经 3 轮补丁仍只能"缩小窗口",单写者化后窗口本身不存在。
// 磁盘被外部整文件替换(json_doctor 恢复/手工修复)由 reload/SyncIfChanged
// 的文件身份、修改时间与长度同步吸收,不属于并发字段写。
//
// 调用者持 Lock
func (s *TokensStore) saveAtomicLocked() error {
	tf := tokensFile{
		Version: 1,
		Tokens:  s.tokens,
	}
	data, err := json.MarshalIndent(&tf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal tokens: %w", err)
	}
	if s.diskIssue != nil {
		return s.diskIssue
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := backupDirCheck(dir, false); err != nil {
		return err
	}
	// 保留旧版的固定临时文件名。只清理上次中断留下的普通文件，
	// 创建时排他打开，不能跟随链接或截断其他对象。
	tmp := s.path + ".tmp"
	if st, err := os.Lstat(tmp); err == nil {
		if !st.Mode().IsRegular() {
			return errors.New("会话临时文件类型异常")
		}
		if err := os.Remove(tmp); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := writeFreshSyncedFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	st, err := os.Lstat(s.path)
	if err != nil {
		return err
	}
	s.lastFile = st
	if err := syncBackupDir(dir); err != nil {
		s.dirty = true
		return err
	}
	s.dirty, s.revokePending = false, nil
	return nil
}

// ErrTokenIDCollision 表示 PutIfAbsent 时 TokenID 已存在
var ErrTokenIDCollision = errors.New("TokenID collision")

// PutIfAbsent 原子性地插入 token,如果 TokenID 已存在返回 ErrTokenIDCollision。
// v2.a hotfix (Gemini 2.1): 取代之前的 "RLock check + Lock put" 两步模式,
// 消除 TOCTOU 竞态。两个并发 IssueToken 即使生成相同 TokenID(2^64 概率≈0),
// 也只会一个成功,另一个拿到 ErrTokenIDCollision 触发外层重试。
func (s *TokensStore) PutIfAbsent(tokenID string, t Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return err
	}
	if s.diskIssue != nil {
		return s.diskIssue
	}
	if _, exists := s.tokens[tokenID]; exists {
		return ErrTokenIDCollision
	}
	s.tokens[tokenID] = t
	if err := s.saveAtomicLocked(); err != nil {
		delete(s.tokens, tokenID)
		return err
	}
	return nil
}

const revokeFailureDetail = "会话撤销未能持久保存，重启后可能恢复。请在本机检查存储并重试撤销。"

// 一次撤销批量落盘。不存在的 ID 保持幂等，已在内存撤销但上次保存失败时重试。
// 内存先禁用，不能把磁盘错误当成持久撤销成功。
func (s *TokensStore) revoke(ids []string, all bool) (int, error) {
	return s.revokeMatching(ids, all, nil)
}

// 登出只撤销刚核验的那一代。管理员指定 ID 或全部撤销的语义保持不变。
func (s *TokensStore) revokeMatching(ids []string, all bool, expected *Token) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.reloadLocked()
	// 浏览器只能撤销已核验的原会话。读取失败时无法确认这一代仍存在，
	// 不使用旧快照报告“已停用”。管理员的明确撤销仍须立即在内存生效。
	if expected != nil && (err != nil || s.diskIssue != nil) {
		return 0, errSessionUnavailable
	}
	n := 0
	retry := false
	disable := func(id string) {
		t, ok := s.tokens[id]
		if !ok || expected != nil && !sameSession(t, *expected) {
			return
		}
		if t.Revoked {
			if _, pending := s.revokePending[id]; pending {
				retry = true
				if expected == nil {
					s.revokePending[id] = revokeTarget{}
				}
			}
			return
		}
		if s.revokePending == nil {
			s.revokePending = make(map[string]revokeTarget)
		}
		var target revokeTarget
		if expected != nil {
			target = revokeTarget{exact: true, created: t.Created, hash: t.Hash}
		}
		s.revokePending[id] = target
		t.Revoked = true
		s.tokens[id] = t
		s.dirty = true
		n++
	}
	if all {
		for id := range s.tokens {
			disable(id)
		}
	} else {
		for _, id := range ids {
			disable(id)
		}
	}
	if err != nil {
		return n, err
	}
	if s.diskIssue != nil {
		return n, s.diskIssue
	}
	// 不把其他会话的落盘错误归给不存在、已换代或已持久化的目标。
	if n == 0 && !retry {
		return n, nil
	}
	return n, s.saveAtomicLocked()
}

func (s *TokensStore) pendingRevocation() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.revokePending) != 0
}

// UpdateLastSeen 更新某 TokenID 的 last_seen 到当前时间。仅内存,不立即持盘。
// middleware 里每次成功验证都调。saveLoop 会定期把内存同步回磁盘。
func (s *TokensStore) UpdateLastSeen(tokenID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.tokens[tokenID]; ok {
		s.updateLastSeenLocked(tokenID, t, time.Now().Unix())
	}
}

func (s *TokensStore) updateLastSeenLocked(tokenID string, t Token, now int64) Token {
	// 同一分钟内的重复访问不标脏，避免频繁落盘。
	if !t.Revoked && now-t.LastSeen >= 60 && (t.LastSeen <= 0 || now-t.LastSeen <= hardExpireSec) {
		t.LastSeen = now
		s.tokens[tokenID] = t
		s.dirty = true
	}
	return t
}

// FlushIfDirty v5.12: 只在有未落盘变化时写盘(SaveLoop 周期调用)。
func (s *TokensStore) FlushIfDirty() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	if err := s.reloadLocked(); err != nil {
		return err
	}
	if !s.dirty {
		return nil
	}
	return s.saveAtomicLocked()
}

// Flush 主动把内存写回磁盘。
func (s *TokensStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return err
	}
	return s.saveAtomicLocked()
}

// Prune 按 hardExpirePruneSec 与 revokedExpireSec 删除超过保留期的条目。
//
// 这是 json_set.sh token_prune 的实际实现(shell 那边只 touch marker,
// 让 httpd 在 pruneLoop 里用 Go json 库可靠执行)。
//
// 返回被删除的数量。
func (s *TokensStore) Prune() (removed int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reloadLocked(); err != nil {
		return 0, err
	}
	if s.diskIssue != nil {
		return 0, s.diskIssue
	}
	now := time.Now().Unix()
	hardExpire := int64(hardExpirePruneSec)
	revokedExpire := int64(revokedExpireSec)

	var toDelete []string
	for tokenID, tok := range s.tokens {
		// 硬过期
		if tok.LastSeen > 0 && (now-tok.LastSeen) > hardExpire {
			toDelete = append(toDelete, tokenID)
			continue
		}
		// 撤销且超过审计期
		if tok.Revoked && tok.LastSeen > 0 && (now-tok.LastSeen) > revokedExpire {
			toDelete = append(toDelete, tokenID)
			continue
		}
	}
	for _, id := range toDelete {
		delete(s.tokens, id)
	}
	if len(toDelete) == 0 {
		return 0, nil
	}
	s.dirty = true
	if err := s.saveAtomicLocked(); err != nil {
		// 注意: 这里内存已删,磁盘写失败,下次 SaveLoop 会重试 flush,
		// 最终一致。但日志应该记录。
		return len(toDelete), fmt.Errorf("prune saveAtomic: %w", err)
	}
	return len(toDelete), nil
}

// SaveLoop 周期把内存 last_seen 变化同步回磁盘。
// 每 30 秒 flush 一次,避免每请求都写盘(I/O 开销 + 跟 json_set.sh 冲突)。
// 设计文档 §3.2 注释: 冲突窗口从每请求缩到 30 秒。
// stop chan 用于 shutdown 通知。
func (s *TokensStore) SaveLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			// 最后一次 flush
			if err := s.FlushIfDirty(); err != nil {
				// 不能 log.Fatal,进程正在退出
				fmt.Fprintf(os.Stderr, "final flush failed: %v\n", err)
			}
			return
		case <-ticker.C:
			if err := s.FlushIfDirty(); err != nil {
				// 非致命,下轮重试
				fmt.Fprintf(os.Stderr, "periodic flush failed: %v\n", err)
			}
		}
	}
}

// Snapshot 返回当前内存中所有 token 的快照(副本).
// rc3.1.14 修 P2 (review §一致性): 之前 apiTokens 直接读磁盘 tokens.json,
// 而 UpdateLastSeen 只更内存 + saveLoop 30s 才同步, UI 看到的 last_seen
// 落后实际最多 30s. 改用 Snapshot 让 UI 拿到最新值.
func (s *TokensStore) Snapshot() map[string]Token {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]Token, len(s.tokens))
	for k, v := range s.tokens {
		out[k] = v
	}
	return out
}
