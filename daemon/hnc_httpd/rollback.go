// rollback.go — v5.29 T3: 升级自动回滚的界面侧(只读转出 + ack)。
//
// 数据来源（由 ./bin/hnc_rollback.sh 写入回执，HTTPD 写入已读标识）：
//
//	data/rollback.json  {"from","to","reason","at","action","record_id"} — 回滚已发生
//	                    from = 启动失败的新版, to = 退回到的上一版(versionCode);
//	                    action = rolled_back / recorded_only / no_snapshot
//	data/rollback.ack   已确认的 record_id，与当前回执一致才隐藏横幅。
//
// 判定逻辑不在本文件: 触发条件(连续 6 次 / 崩溃 ≥ 5)在 hnc_rollback.sh,
// 本文件只读取回执。存在记录不一定已完成回退，运行版本和配置分别核对。
package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// rollbackJSON hnc_rollback.sh 写的文件结构(字段名与 shell printf 一致)。
type rollbackJSON struct {
	RecordID string `json:"record_id,omitempty"`
	From     string `json:"from"`
	To       string `json:"to"`
	Reason   string `json:"reason"`
	At       int64  `json:"at"`
	Action   string `json:"action"`
}

var rollbackIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// 旧脚本的回执缺少独立编号，用原件摘要给同一条记录提供稳定标识。
// 空文件无法证明曾确认哪一条，重新确认后即可迁移到带编号的格式。
func parseRollbackRecord(b []byte) (rollbackJSON, bool) {
	var r rollbackJSON
	if len(b) > 64<<10 || json.Unmarshal(b, &r) != nil || r.From == "" {
		return r, false
	}
	if r.RecordID == "" {
		r.RecordID = fmt.Sprintf("legacy-%x", sha256.Sum256(b))
	}
	return r, rollbackIDPattern.MatchString(r.RecordID)
}

func (r rollbackJSON) acknowledged(b []byte) bool {
	return strings.TrimSuffix(string(b), "\n") == r.RecordID
}

func (r rollbackJSON) validTarget() bool {
	// 与脚本 rb_norm_vc 一样，忽略前导零后最多九位。0/unknown 不能确认版本。
	from, errFrom := strconv.ParseUint(r.From, 10, 32)
	to, errTo := strconv.ParseUint(r.To, 10, 32)
	return errFrom == nil && errTo == nil && from > 0 && from < 1e9 && to > 0 && to < 1e9 && to != from
}

func (r rollbackJSON) configNote() string {
	for _, field := range strings.Fields(r.Reason) {
		switch field {
		case "config_restore=skipped":
			return "跳过了配置恢复，保留了原有配置。"
		case "config_restore=absent":
			return "没有配置快照，请核对配置。"
		case "config_restore=restored":
			return "已恢复配置快照。"
		}
	}
	return "记录未注明配置恢复结果，请核对配置。"
}

// isStaleRollbackRecord 仅当 runtime_version 非空(且非 "0")且既不等于 from 也不等于 to 时,
// 判定历史 rollback.json 为已升级跨越后的陈旧记录。
func isStaleRollbackRecord(runtimeVer, from, to string) bool {
	rv := strings.TrimSpace(runtimeVer)
	if rv == "" || rv == "0" {
		return false
	}
	return rv != strings.TrimSpace(from) && rv != strings.TrimSpace(to)
}

// rollbackOut /api/health 的 rollback 段。rolled=false 且无文件时整个为
// nil(前端不显示)。已读须与本次回执编号相符。
type rollbackOut struct {
	RecordID     string `json:"record_id"`
	Rolled       bool   `json:"rolled"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	FromName     string `json:"from_name,omitempty"` // 5290001 → 5.29.0-rc1(横幅显示用)
	ToName       string `json:"to_name,omitempty"`
	Reason       string `json:"reason,omitempty"`
	At           int64  `json:"at,omitempty"`
	Action       string `json:"action,omitempty"`
	Acknowledged bool   `json:"acknowledged"`
	Pinned       bool   `json:"pinned"`
}

// rollbackStatus 读文件构造输出(文件缺失 / 坏 JSON → nil, 不报错:
// 横幅是增强功能, 不能影响探活)。
func (s *server) rollbackStatus() *rollbackOut {
	data := filepath.Join(s.hncDir, "data")
	b, err := readStatusFile(filepath.Join(data, "rollback.json"), 64<<10)
	if err != nil {
		return nil
	}
	r, ok := parseRollbackRecord(b)
	if !ok {
		return nil
	}
	rvBytes, _ := readStatusFile(filepath.Join(data, "runtime_version"), 256)
	rv := strings.TrimSpace(string(rvBytes))
	if isStaleRollbackRecord(rv, r.From, r.To) {
		return nil
	}
	out := &rollbackOut{
		RecordID: r.RecordID,
		Rolled:   true,
		From:     r.From,
		To:       r.To,
		FromName: vcName(r.From),
		ToName:   vcName(r.To),
		Reason:   r.Reason,
		At:       r.At,
		Action:   r.Action,
	}
	if ack, err := readStatusFile(filepath.Join(data, "rollback.ack"), 256); err == nil {
		out.Acknowledged = r.acknowledged(ack)
	}
	if r.Action == "rolled_back" && r.validTarget() && rv != r.From {
		pin, err := readStatusFile(filepath.Join(data, "rollback.pinned"), 256)
		out.Pinned = err == nil && strings.TrimSpace(string(pin)) == r.From
	}
	return out
}

// vcName versionCode 转成版本名(不带前导 v, 前端横幅与自检文案自行补 v):
//   - v5.x 旧号段 (5MMPRRR): 5290001 → "5.29.0-rc1", 5180000 → "5.18.0"
//   - v6.x 新号段 (MMMPPPP, major >= 6):
//     正式版 (PPPP < 9100):  6000000 → "6.0.0", 6000001 → "6.0.1", 6010000 → "6.1.0"
//     预发布走廊 (PPPP >= 9100, 对应下一 minor):
//     9101..9199 → alpha.N (如 6009101 → "6.1.0-alpha.1")
//     9201..9299 → beta.N  (如 6009201 → "6.1.0-beta.1")
//     9301..9999 → rc.N    (如 6009301 → "6.1.0-rc.1")
//
// 认不出的原样返回。
func vcName(code string) string {
	if len(code) != 7 {
		return code
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return code
		}
	}
	major := int(code[0] - '0')
	minor, _ := strconv.Atoi(code[1:3])
	if major >= 6 {
		rem, _ := strconv.Atoi(code[3:7])
		if rem < 9100 {
			return fmt.Sprintf("%d.%d.%d", major, minor, rem)
		}
		nextMajor, nextMinor := major, minor+1
		if nextMinor >= 100 {
			nextMajor++
			nextMinor = 0
		}
		switch {
		case rem >= 9101 && rem <= 9199:
			return fmt.Sprintf("%d.%d.0-alpha.%d", nextMajor, nextMinor, rem-9100)
		case rem >= 9201 && rem <= 9299:
			return fmt.Sprintf("%d.%d.0-beta.%d", nextMajor, nextMinor, rem-9200)
		case rem >= 9301 && rem <= 9999:
			return fmt.Sprintf("%d.%d.0-rc.%d", nextMajor, nextMinor, rem-9300)
		default:
			return code
		}
	}
	rc, _ := strconv.Atoi(code[4:7])
	name := fmt.Sprintf("%c.%d.%c", code[0], minor, code[3])
	if rc > 0 {
		name += fmt.Sprintf("-rc%d", rc)
	}
	return name
}

// 只确认用户实际看到的记录。脚本发布新回执不依赖 HTTPD，故写后还要复核。
func (s *server) apiRollbackAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
		return
	}
	var req struct {
		RecordID string `json:"record_id"`
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if err != nil || json.Unmarshal(b, &req, json.RejectUnknownMembers(true)) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "回退确认参数无效，请刷新后重试"})
		return
	}
	ok, err := s.confirmRollback(req.RecordID)
	switch {
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "无法保存回退确认"})
	case !ok:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "回退记录已变化，请刷新后确认"})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true, "record_id": req.RecordID})
	}
}

func (s *server) confirmRollback(id string) (bool, error) {
	s.rollbackAckMu.Lock()
	defer s.rollbackAckMu.Unlock()
	current := s.rollbackStatus()
	if current == nil || current.RecordID != id {
		return false, nil
	}
	if current.Acknowledged {
		return true, nil
	}
	ack := filepath.Join(s.hncDir, "data", "rollback.ack")
	if err := writeFileAtomicWithPerm(ack, []byte(id+"\n"), 0600); err != nil {
		return false, err
	}
	current = s.rollbackStatus()
	return current != nil && current.RecordID == id && current.Acknowledged, nil
}

// scRollbackItem 自检「升级状态」行(rollback.go 顶部注释同源)。
func scRollbackItem(c *scCtx) scItem {
	it := scItem{ID: "rollback", Label: "升级状态"}
	b, err := c.env.ReadFile(c.hnc("data", "rollback.json"))
	if os.IsNotExist(err) {
		it.Status, it.Value = scOK, "正常"
		it.Detail = "没有回滚记录"
		return it
	}
	r, ok := parseRollbackRecord(b)
	if err != nil || !ok {
		it.Status, it.Value = scWarn, "回滚结果未确认"
		it.Detail = "回滚记录无法读取或不完整，请核对当前运行版本和配置。"
		return it
	}
	rv := c.readTrim(c.hnc("data", "runtime_version"))
	if isStaleRollbackRecord(rv, r.From, r.To) {
		it.Status, it.Value = scOK, "正常"
		it.Detail = "没有当前版本的自动回滚记录"
		return it
	}
	from, to := vcName(r.From), vcName(r.To)
	if from == "unknown" || from == "0" {
		from = "新版本"
	}
	it.Status, it.Value = scWarn, "回滚结果未确认"
	it.Detail = fmt.Sprintf("检测到 %s 启动失败。", from)
	switch {
	case r.Action == "recorded_only":
		it.Value = from + " 启动失败(仅记录)"
		it.Detail += "自动回滚已关闭，本次只记录未回滚。"
	case r.Action == "no_snapshot":
		it.Value = from + " 启动失败(无快照)"
		it.Detail += "没有可用快照，无法自动退回。"
	case r.Action != "rolled_back" || !r.validTarget():
		it.Detail += "回滚结果未确认，请核对当前运行版本和配置。"
	case rv == r.From:
		it.Detail += "运行版本与回滚记录不一致，请核对实际版本和配置。"
	default:
		it.Value = "已自动退回 " + to
		if rv == r.To && c.readTrim(c.hnc("data", "rollback.pinned")) == r.From {
			it.Detail += "已固定运行 " + to + "，管理器可能仍显示安装版 " + from + "。"
		} else {
			it.Detail += "记录显示已退回 " + to + "，管理器显示的是安装版本。"
		}
		it.Detail += r.configNote()
	}
	if ack, err := c.env.ReadFile(c.hnc("data", "rollback.ack")); err == nil && r.acknowledged(ack) {
		if r.Action == "no_snapshot" || r.Action == "recorded_only" || (r.Action == "rolled_back" && r.validTarget() && rv != r.From) {
			it.Status = scOK
		}
		it.Value += "(已确认)"
	} else {
		it.Fix = "核对后点顶部横幅的「知道了」。如需分享诊断包，请先检查并脱敏。"
	}
	return it
}
