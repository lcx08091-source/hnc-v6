package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

const radioTrialDuration = time.Minute

// Token 只用于绑定同一时刻的数据卡及用户偏好，不能替代本机身份鉴权。
// 接口只展示用户偏好。驻留和速率必须通过另外的实时评估观察。
type radioPreferenceStatus struct {
	Lock        *radioLockStatus      `json:"lock,omitempty"`
	RecentLock  *radioLockStatus      `json:"recent_lock,omitempty"`
	PerCard     bool                  `json:"per_card,omitempty"`
	Cards       *radioCards           `json:"cards,omitempty"`
	State       string                `json:"state"`
	Detail      string                `json:"detail"`
	Slot        int                   `json:"slot"`
	Known       bool                  `json:"known"`
	NRAllowed   bool                  `json:"nr_allowed"`
	CanCheck    bool                  `json:"can_check,omitempty"`
	Check       *radioPreferenceCheck `json:"check,omitempty"`
	CanVerify   bool                  `json:"can_verify,omitempty"`
	Verifying   bool                  `json:"verifying,omitempty"`
	CanTrial    bool                  `json:"can_trial"`
	CanRestore  bool                  `json:"can_restore"`
	CanKeep     bool                  `json:"can_keep"`
	CanSettings bool                  `json:"can_settings"`
	Token       string                `json:"token"`
	Seconds     int                   `json:"seconds"`
}

// 持久化到 data，独立于短期 run 目录。重启后即恢复，不延续旧挑战或计时。
// 不保存基站信息、手机号码、SIM 标识和原始 dumpsys 文本。
type radioPending struct {
	Modem            *modemRecord `json:"modem,omitempty"`
	Bridge           bool         `json:"bridge,omitempty"`
	PeerBefore       int          `json:"peer_before,omitempty"`
	HadData          bool         `json:"had_data,omitempty"`
	Attempts         int          `json:"attempts,omitempty"`
	RestoreAttempted bool         `json:"restore_attempted,omitempty"` // 发命令前落盘，重启也不重复写入
	WatchUntil       int64        `json:"watch_until,omitempty"`       // 重启仍按准备写入时的期限核对迟到的变更
	ID               string       `json:"id"`
	Slot             int          `json:"slot"`
	Before           int          `json:"before"`
	Target           int          `json:"target"`
	Peer             string       `json:"peer,omitempty"` // 仅 30 秒验证保存副卡映射与原偏好的摘要
}

func (p radioPending) duration() time.Duration {
	if p.Modem == nil && !p.Bridge && p.Peer != "" {
		return radioVerifyDuration
	}
	return radioTrialDuration
}

// A receipt-only withdrawal is not a retryable operation. This replaces
// the journal atomically and retains no original policy or target. The
// existing maintenance guard sees the marker until the local user reviews it.
type withdrawalNotice struct {
	Family string `json:"withdrawn"`
	Slot   int    `json:"slot"`
	Other  bool   `json:"other,omitempty"`
}

func (n withdrawalNotice) valid() bool {
	return (n.Slot == 1 || n.Slot == 2) && (n.Family == "nr_channel" || n.Family == "nr_pci")
}

type radioTrialController struct {
	notice         *withdrawalNotice
	noticeID       string
	modem          modemSession
	bridge         cardBridge
	cards          cardSession
	dir            string
	run            radioTrialCommand
	profiles       map[radioFirmware]radioPolicyCheck
	validation     map[radioFirmware]radioPolicyCheck
	verifyOffer    bool
	settings       bool
	mu             sync.Mutex
	wake           chan struct{}
	stopping       bool
	token          string
	offer          radioReading
	current        radioReading
	last           *radioPreferenceStatus
	lastUntil      time.Time
	offeredAt      time.Time
	trial          *radioPending
	written        os.FileInfo
	deadline       time.Time
	nextInspect    time.Time
	uncertainUntil time.Time
	loadFailed     bool
}

func newRadioTrialController(dir string) *radioTrialController {
	c := &radioTrialController{dir: dir, run: androidRadioCmd, profiles: verifiedRadioFirmware, validation: validationRadioFirmware, settings: runtime.GOOS == "android" && os.Geteuid() == 0, wake: make(chan struct{}, 1)}
	if c.settings {
		c.bridge = c.androidCards
		c.modem.run = androidModem
	}
	c.loadFailed = c.load() != nil
	return c
}

func (c *radioTrialController) path() string {
	return filepath.Join(c.dir, "data", "radio_trial.pending")
}

var errRadioJournal = errors.New("蜂窝恢复记录异常，请在系统设置核对")
var errRadioBusy = errors.New("正在核对蜂窝状态，请稍后重试")
var errRadioStale = errors.New("偏好或试用已变化，请重新读取")

func (c *radioTrialController) load() error {
	if err := backupDirCheck(filepath.Dir(c.path()), false); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return errRadioJournal
	}
	st, err := os.Lstat(c.path())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !runfs.ValidRegular(st) || st.Mode().Perm() != 0600 {
		return errRadioJournal
	}
	b, err := runfs.ReadRegular(c.path(), modemPipeLimit)
	var p radioPending
	if err != nil || !runfs.StillSource(c.path(), st) {
		return errRadioJournal
	}
	if json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil {
		var n withdrawalNotice
		if json.Unmarshal(b, &n, json.RejectUnknownMembers(true)) != nil || !n.valid() {
			return errRadioJournal
		}
		c.notice, c.written = &n, st
		return nil
	}
	if !p.valid() {
		return errRadioJournal
	}
	c.trial, c.written = &p, st
	if !p.RestoreAttempted && p.WatchUntil > 0 {
		// 仅当重启后的第一次回读仍为旧值时保留观察窗口，不续期或重放操作。
		now := time.Now()
		c.uncertainUntil = now.Add(min(time.UnixMilli(p.WatchUntil).Sub(now), p.duration()))
	}
	return nil
}

func (c *radioTrialController) save(p radioPending) error {
	// An unfinished JSON import blocks new trials. It cannot own this
	// separate, non-exportable file or prevent restoration of a change
	// we already journalled. Revalidate the directory and existing inode.
	if c.notice != nil || (c.trial == nil && checkConfigWriteTarget(c.dir) != nil) || backupDirCheck(filepath.Dir(c.path()), false) != nil ||
		(c.trial != nil && !c.ownsRecord()) {
		return errRadioJournal
	}
	b, err := json.Marshal(p)
	if err != nil {
		return errRadioJournal
	}
	st, err := runfs.PublishSnapshot(c.path(), b, 0600, c.written)
	if err != nil {
		return errRadioJournal
	}
	c.trial, c.written = &p, st
	// 发布后读回，写入失败时绝不进入基带控制路径。
	if !c.syncJournalDir() || !c.ownsRecord() {
		c.loadFailed = true
		return errRadioJournal
	}
	return nil
}

func (c *radioTrialController) retainWithdrawal(other bool) radioLockStatus {
	p := c.trial
	failure := func() radioLockStatus {
		c.loadFailed = true
		return radioLockStatus{State: "conflict", Detail: errRadioJournal.Error()}
	}
	if p == nil || p.Modem == nil || p.Modem.QMI == nil || !p.Modem.QMI.AckTrial71 ||
		!p.Modem.ClearAck || p.Modem.Displaced || !c.ownsRecord() {
		return failure()
	}
	n := withdrawalNotice{Family: p.Modem.QMI.Family, Slot: p.Slot, Other: other}
	b, err := json.Marshal(n)
	if err != nil || !n.valid() {
		return failure()
	}
	st, err := runfs.PublishSnapshot(c.path(), b, 0600, c.written)
	if err != nil {
		return failure()
	}
	c.notice, c.written, c.trial, c.token = &n, st, nil, ""
	c.nextInspect, c.uncertainUntil, c.deadline = time.Time{}, time.Time{}, time.Time{}
	c.modem = modemSession{run: c.modem.run}
	if !c.syncJournalDir() || !c.ownsRecord() {
		return failure()
	}
	return c.lockStatus()
}

func (c *radioTrialController) ownsRecord() bool {
	if (c.trial == nil) == (c.notice == nil) || c.written == nil {
		return false
	}
	// 同一 inode 上等长改写可以保留修改时间。替换、删除或发命令前
	// 重新核对权限、文件身份和完整内容，不能只比较元数据。
	verification := radioTrialController{dir: c.dir}
	return verification.load() == nil && verification.written != nil && reflect.DeepEqual(verification.notice, c.notice) &&
		reflect.DeepEqual(verification.trial, c.trial) && os.SameFile(c.written, verification.written) &&
		runfs.StillSource(c.path(), c.written)
}

// 返回成功后才允许 UI 展示“保留”。若停机时删除未同步，将无法区分
// 已确认保留和仍需恢复，应给出明确的不确定状态。
func (c *radioTrialController) clear() bool {
	if !c.ownsRecord() || os.Remove(c.path()) != nil {
		return false
	}
	c.trial, c.written, c.token, c.deadline = nil, nil, "", time.Time{}
	c.notice, c.noticeID = nil, ""
	c.nextInspect, c.uncertainUntil = time.Time{}, time.Time{}
	return c.syncJournalDir()
}

func (c *radioTrialController) syncJournalDir() bool {
	dir, err := os.Open(filepath.Dir(c.path()))
	if err != nil {
		return false
	}
	defer dir.Close()
	return dir.Sync() == nil
}

func radioChallenge() string {
	var data [16]byte
	rand.Read(data[:])
	return hex.EncodeToString(data[:])
}

func (c *radioTrialController) canOpenSettings() bool {
	// 试用期间先明确保留或恢复。恢复失败时允许用户自行核对原卡，
	// 不丢弃待恢复记录，也不因打开系统设置而假定已经恢复。
	return c.settings && (c.trial == nil || c.loadFailed || c.deadline.IsZero())
}

func (c *radioTrialController) status(state, detail string, r radioReading) radioPreferenceStatus {
	return radioPreferenceStatus{State: state, Detail: detail, Slot: r.slot, Known: r.mask != 0, NRAllowed: r.mask&radioNR != 0, CanSettings: c.canOpenSettings(), CanCheck: c.settings && c.trial == nil && !c.loadFailed}
}

// 设备休眠时 Android CLOCK_MONOTONIC 可能停走，唤醒后同时检查墙钟。
// 墙钟倒退不能延长试用期限。
func radioRemaining(deadline time.Time) time.Duration {
	now := time.Now()
	return min(deadline.Sub(now), deadline.Round(0).Sub(now.Round(0)))
}

func (c *radioTrialController) recoveryTableAvailable() bool {
	if c.trial.Bridge {
		return c.bridge != nil && c.trial.Attempts < cardAutoRestores
	}
	if c.trial.Peer != "" {
		return len(c.validation) != 0
	}
	return len(c.profiles) != 0
}

func (c *radioTrialController) pendingStatus(r radioReading) radioPreferenceStatus {
	p := c.trial
	if p == nil || c.loadFailed {
		return c.status("conflict", errRadioJournal.Error(), r)
	}
	if r.id != p.ID || r.slot != p.Slot {
		r = radioReading{}
	}
	c.current = r
	v := c.status("recovering", "偏好恢复尚未核实，请保持原数据卡并在系统设置中核对。", r)
	v.Slot = p.Slot
	v.Verifying = p.Peer != ""
	if p.RestoreAttempted {
		c.token = ""
		if r.mask == p.Before && p.Peer != "" {
			v.Detail = "上网卡已读到原偏好，副卡尚未核实。请保留原卡并刷新核对。"
			return v
		}
		original := "不允许 5G"
		if p.Before&radioNR != 0 {
			original = "允许 5G"
		}
		v.Detail = "恢复结果尚未核实，不会重复写入。请在系统设置中核对原上网卡，恢复为“" + original + "”后刷新。"
		return v
	}
	if !c.recoveryTableAvailable() || r.id != "" && (!r.reversible || r.validationOnly != (p.Peer != "")) {
		c.token = ""
		v.Detail = "当前条件不允许写入。请在系统设置中核对并恢复原上网卡偏好，再刷新。"
		return v
	}
	if c.token == "" {
		c.token = radioChallenge()
	}
	v.Token = c.token
	v.CanRestore = true
	left := radioRemaining(c.deadline)
	if left > 0 {
		v.State = "trial"
		v.Detail = "临时偏好已回读，实际驻留请重新评估。未确认将自动恢复。"
		v.Seconds = int((left + time.Second - 1) / time.Second)
		if v.Verifying {
			v.Detail = "已回读上网卡临时偏好，副卡未变。到期尝试恢复，不能保留。"
		}
		v.CanKeep = !v.Verifying && !r.validationOnly && p.healthy(r)
	}
	return v
}

func (p *radioPending) healthy(r radioReading) bool {
	return !p.RestoreAttempted && r.validationOnly == (p.Peer != "") &&
		r.reversible && r.id == p.ID && r.slot == p.Slot && r.mask == p.Target && r.idle && r.active && r.connected
}

func (c *radioTrialController) healthyTrial(ctx context.Context, r radioReading) bool {
	p := c.trial
	return p.healthy(r) && r.peer == c.offer.peer && (p.Peer == "" || p.Peer == r.peerKey()) && c.peerConfirmed(ctx, r)
}

func (c *radioTrialController) offerStatus(ctx context.Context) radioPreferenceStatus {
	if c.verifyOffer {
		c.token = ""
		c.verifyOffer = false
	}
	r, err := c.read(ctx)
	if err != nil || !r.reversible || r.validationOnly || !r.idle || !r.active || !r.connected {
		c.token = ""
	}
	if err != nil || !r.exact {
		return c.status("unavailable", errRadioRead.Error()+"，可在系统设置中查看。", radioReading{})
	}
	if r.reversible && r.validationOnly {
		return c.status("readonly", "该固件仅允许核对双卡后验证临时关闭与恢复。", r)
	}
	if !r.reversible {
		return c.status("readonly", "当前组合未验证按卡写入和恢复，仅显示用户偏好。", r)
	}
	if !r.idle || !r.active || !r.connected {
		return c.status("readonly", "需确认所有卡空闲且蜂窝数据已连接。", r)
	}
	if r.mask == r.peer.mask || !c.peerConfirmed(ctx, r) {
		c.token = ""
		return c.status("readonly", "无法核对两槽的独立偏好，请到系统设置检查。", r)
	}
	if r != c.offer || c.token == "" || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 {
		c.offer, c.token, c.offeredAt = r, radioChallenge(), time.Now()
	}
	v := c.status("ready", "只切换是否允许 5G，保留其余制式。切换时热点可能短时断网。", r)
	v.CanTrial, v.Token = true, c.token
	return v
}

func (c *radioTrialController) start(ctx context.Context, enable, verify bool) (radioPreferenceStatus, error) {
	before := c.offer
	validMode := c.verifyOffer == verify && before.validationOnly == verify && (!verify || !enable)
	c.token, c.verifyOffer = "", false
	if !validMode || !before.reversible || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 || (before.mask&radioNR != 0) == enable {
		return c.status("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	r, err := c.read(ctx)
	if err != nil || r != before || !r.active || !r.idle || !r.connected || r.mask == r.peer.mask || ctx.Err() != nil {
		return c.status("conflict", errRadioStale.Error(), r), errRadioStale
	}
	p := radioPending{ID: r.id, Slot: r.slot, Before: r.mask, Target: r.mask ^ radioNR}
	if verify {
		p.Peer = r.peerKey()
		if p.Peer == "" {
			return c.status("conflict", errRadioStale.Error(), r), errRadioStale
		}
	}
	deadline := time.Now().Add(p.duration())
	p.WatchUntil = deadline.UnixMilli()
	if err = c.save(p); err != nil {
		return c.status("conflict", err.Error(), r), err
	}
	if !c.sameUser(ctx, r, true) ||
		!c.ownsRecord() || ctx.Err() != nil || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 || radioRemaining(deadline) <= 0 {
		return c.finish("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	c.token = radioChallenge()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	// completed 也可能只表示请求已受理。尚未核实目标值前，不能把
	// 两处缓存中的原值当成已经恢复。观察窗口与落盘的期限保持一致。
	c.deadline, c.uncertainUntil = deadline, deadline
	if !c.set(ctx, r.slot, p.Target) {
		return c.recover(), errors.New("未确认偏好写入")
	}
	got, err := c.read(ctx)
	if err != nil || !c.healthyTrial(ctx, got) || ctx.Err() != nil || radioRemaining(c.deadline) <= 0 {
		return c.recover(), errors.New("无法核对试用状态")
	}
	return c.pendingStatus(got), nil
}

func (c *radioTrialController) finish(state, detail string, r radioReading) radioPreferenceStatus {
	if !c.clear() {
		c.loadFailed = true
		return c.status("conflict", errRadioJournal.Error(), r)
	}
	return c.status(state, detail, r)
}

// 即使发起请求的浏览器已经断开，也要独立尝试恢复。无服务时可恢复，
// 卡槽、订阅、通话或固件无法核实时保留恢复记录，不向另一张卡写入。
func (c *radioTrialController) recover() radioPreferenceStatus {
	if c.trial != nil && c.trial.Modem != nil {
		v := c.restoreLock(false)
		return radioPreferenceStatus{State: v.State, Detail: v.Detail}
	}
	if c.trial != nil && c.trial.Bridge {
		return c.restoreCard(false)
	}
	c.deadline = time.Time{}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return c.reconcile(ctx, true)
}

// 人工恢复后可通过刷新核销原卡记录。只读刷新和重启后的重查都不能
// 重发已尝试的恢复命令，即使首个回执丢失或回读暂时还是试用值。
func (c *radioTrialController) reconcile(ctx context.Context, allowRestore bool) radioPreferenceStatus {
	p := c.trial
	if p == nil || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return c.status("conflict", errRadioJournal.Error(), radioReading{})
	}
	r, err := c.read(ctx)
	if err != nil || ctx.Err() != nil || r.id != p.ID || r.slot != p.Slot {
		return c.pendingStatus(radioReading{})
	}
	if r.mask == p.Target && !r.idle {
		return c.pendingStatus(radioReading{})
	}
	if r.mask == p.Target && allowRestore && !p.RestoreAttempted && r.reversible && r.validationOnly == (p.Peer != "") {
		if !c.peerConfirmed(ctx, r) {
			return c.pendingStatus(radioReading{})
		}
		// 先原子标记再发命令。若进程在两者之间退出，重启后只能人工核对。
		marked := *p
		marked.RestoreAttempted = true
		if c.save(marked) != nil {
			return c.pendingStatus(radioReading{})
		}
		if !c.sameUser(ctx, r, false) || !c.ownsRecord() || ctx.Err() != nil {
			// 明确没有下发命令，才允许撤销本次标记，留待原卡重新匹配。
			if c.save(*p) != nil {
				c.loadFailed = true
			}
			return c.pendingStatus(radioReading{})
		}
		c.uncertainUntil = time.Time{}
		c.set(ctx, p.Slot, p.Before)
		r, err = c.read(ctx)
		if err != nil || ctx.Err() != nil || r.id != p.ID || r.slot != p.Slot {
			return c.pendingStatus(radioReading{})
		}
	}
	switch r.mask {
	case p.Target:
		return c.pendingStatus(r)
	case p.Before:
		// 电话服务异步提交，超时后立刻读到原值不能证明设置请求已被撤销。
		if radioRemaining(c.uncertainUntil) > 0 {
			v := c.pendingStatus(r)
			v.Detail = "暂时读到原值，仍在核对迟到的系统变更。"
			return v
		}
	default:
		return c.finish("conflict", "偏好已由系统或其他工具改动，未覆盖当前值。", r)
	}
	peerConflict := false
	if p.Peer != "" {
		// 只还原原上网卡。即使副卡已变化，也绝不向副卡发出补偿写入。
		key := r.peerKey()
		other := c.slotMask(ctx, 3-r.slot)
		if key == "" || other == 0 || ctx.Err() != nil {
			return c.pendingStatus(r)
		}
		peerConflict = key != p.Peer || other != r.peer.mask
	}
	// 固件与副卡核对期间，旧缓存可能回闪，原槽也可能换卡。核销前
	// 再读一次映射和偏好，不要求蜂窝已联网，不再次下发恢复命令。
	again, _, err := c.userSnapshot(ctx)
	if err != nil || ctx.Err() != nil || !again.exact || again.sub != r.sub ||
		again.slot != p.Slot || again.mask != p.Before || p.Peer != "" && again.peer != r.peer {
		return c.pendingStatus(radioReading{})
	}
	if p.Peer != "" {
		if peerConflict {
			return c.finish("conflict", "原上网卡偏好已恢复，副卡与原值未核对一致，请到系统设置检查。", r)
		}
		return c.finish("restored", "上网卡原偏好已恢复，副卡与验证前一致。实际驻留请重新评估。", r)
	}
	return c.finish("restored", "已回读原用户偏好，实际驻留请重新评估。", r)
}

func (c *radioTrialController) inspect(ctx context.Context, keep bool) radioPreferenceStatus {
	if c.trial != nil && c.trial.Bridge {
		return c.inspectCards(ctx, keep)
	}
	if radioRemaining(c.deadline) <= 0 {
		return c.recover()
	}
	r, err := c.read(ctx)
	if err != nil || !c.healthyTrial(ctx, r) ||
		keep && !c.sameUser(ctx, r, true) || !c.ownsRecord() || ctx.Err() != nil || radioRemaining(c.deadline) <= 0 {
		return c.recover()
	}
	v := c.pendingStatus(r)
	if v.State != "trial" || keep && !v.CanKeep {
		return c.recover()
	}
	if keep {
		return c.finish("kept", "已保留当前用户偏好。", r)
	}
	return v
}

func (s *server) radioPreference(ctx context.Context, op, token string) (radioPreferenceStatus, error) {
	c := s.radioTrial
	if c == nil {
		return radioPreferenceStatus{}, errRadioRead
	}
	if !c.mu.TryLock() {
		return radioPreferenceStatus{}, errRadioBusy
	}
	defer c.mu.Unlock()
	if c.stopping || ctx.Err() != nil || op != "restore" && (s.simActive() || s.draining.Load()) {
		return radioPreferenceStatus{}, errRadioStale
	}
	if c.notice != nil && !c.loadFailed {
		if op != "state" && op != "check" {
			return radioPreferenceStatus{}, errRadioStale
		}
		lock := c.lockStatus()
		return radioPreferenceStatus{State: "readonly", Slot: c.notice.Slot, Detail: "请先核对上次 5G 试用后的网络。", Lock: &lock}, nil
	}
	if runtime.GOOS == "android" && op != "restore" && c.trial == nil && s.CoreHub().AndroidBridgeBulkhead.CircuitState() == "open" {
		return c.status("unavailable", "系统服务暂时不可用，请稍后重试。", radioReading{}), nil
	}
	if op == "settings" && c.canOpenSettings() {
		c.token, c.last, c.cards = "", nil, cardSession{}
		c.modem.offer = modemOffer{}
		if c.openSettings(ctx) {
			return c.status("settings", "已请求打开系统网络设置，返回后请重新评估。", radioReading{}), nil
		}
		return c.status("unavailable", "系统未确认打开，请手动进入手机的移动网络设置。", radioReading{}), nil
	}
	if c.loadFailed {
		if op == "state" {
			return c.status("conflict", errRadioJournal.Error(), radioReading{}), nil
		}
		return c.status("conflict", errRadioJournal.Error(), radioReading{}), errRadioJournal
	}
	if c.trial != nil && c.trial.Modem != nil {
		if op != "state" && op != "check" {
			return radioPreferenceStatus{}, errRadioStale
		}
		lock := c.lockStatus()
		return radioPreferenceStatus{State: "readonly", Slot: c.trial.Slot, Detail: "频段或小区试用未结束，请先恢复原设置。", Lock: &lock}, nil
	}
	if op != "state" && op != "check" && op != "restore" {
		c.modem.offer = modemOffer{}
	}
	if c.trial == nil && c.bridge != nil {
		switch op {
		case "state", "check":
			if op == "check" || c.last == nil || radioRemaining(c.lastUntil) <= 0 {
				c.last = nil
				if v, handled := c.readCards(ctx, op == "check"); handled {
					// Keep the last completed result visible across app switches
					// without treating it as a pending trial or blocking new offers.
					if recent := c.lockStatus(); recent.State == "restored" || recent.State == "conflict" || recent.State == "unconfirmed" || recent.State == "ended_external" {
						v.RecentLock = &recent
					}
					return v, nil
				}
			}
		case "disable_nr", "allow_nr":
			if token != "" && (token == c.cards.tickets[0] || token == c.cards.tickets[1]) {
				return c.startCard(ctx, token, op == "allow_nr")
			}
		}
	}
	if op != "state" && op != "check" && (token == "" || token != c.token) {
		return radioPreferenceStatus{}, errRadioStale
	}
	if c.trial != nil && c.trial.Bridge {
		switch op {
		case "state":
			if c.deadline.IsZero() {
				return c.reconcileCards(ctx, false, false), nil
			}
			return c.cardTrialStatus(c.cards.frame), nil
		case "restore":
			return c.restoreCard(true), nil
		case "keep":
			if !c.deadline.IsZero() {
				return c.inspectCards(ctx, true), nil
			}
		}
		return radioPreferenceStatus{}, errRadioStale
	}
	if c.trial != nil {
		switch op {
		case "state":
			// 恢复由独立后台任务处理。查询不额外触发系统写入。
			if c.deadline.IsZero() {
				return c.reconcile(ctx, false), nil
			}
			return c.pendingStatus(c.current), nil
		case "restore":
			if c.trial.RestoreAttempted {
				return radioPreferenceStatus{}, errRadioStale
			}
			return c.recover(), nil
		case "keep":
			if c.trial.Peer != "" || c.deadline.IsZero() {
				return radioPreferenceStatus{}, errRadioStale
			}
			return c.inspect(ctx, true), nil
		}
	} else {
		switch op {
		case "state":
			if c.last != nil {
				v := *c.last
				c.last = nil
				if radioRemaining(c.lastUntil) > 0 {
					return v, nil
				}
			}
			return c.offerStatus(ctx), nil
		case "check":
			c.last = nil
			// Keep the exact-mask command and recovery path for qualified firmware.
			if c.settings && len(c.profiles) == 0 && len(c.validation) == 0 && runtime.GOOS == "android" {
				raw, ok := s.androidPolicyFrame(ctx, "slots")
				if v, handled := c.typedCheck(raw, ok); handled {
					return v, nil
				}
			}
			return c.checkPreference(ctx), nil
		case "allow_nr", "disable_nr", "verify_nr":
			return c.start(ctx, op == "allow_nr", op == "verify_nr")
		}
	}
	return radioPreferenceStatus{}, errRadioStale
}

// 关闭页面不影响恢复。仅在试用期或存在未处理记录时唤醒。进程重启
// 不继续老的计时，读到手动保留前的记录即尝试恢复。
func (s *server) radioTrialLoop(stop <-chan struct{}) {
	c := s.radioTrial
	delay := 5 * time.Second
	rechecks := 0
	for {
		c.mu.Lock()
		var next <-chan time.Time
		// A verified, live trial already sampled the slot in its readback.
		// A queued wake must not immediately re-launch the phone helper and
		// block a first keep, restore or extension. A recovery or restart
		// has no live deadline and is never delayed by this check.
		if wait := min(radioRemaining(c.nextInspect), radioRemaining(c.deadline)); c.trial != nil && !c.loadFailed && wait > 0 {
			next = time.After(wait)
		} else if c.trial != nil && !c.loadFailed && c.trial.Modem != nil {
			if delay := c.monitorLock(); delay > 0 {
				next = time.After(delay)
			}
		} else if c.trial != nil && !c.loadFailed {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			v := c.inspect(ctx, false)
			cancel()
			if c.trial == nil {
				// 下次查询可区分自动恢复和用户在系统设置内另行修改。
				c.last, c.lastUntil = &v, time.Now().Add(30*time.Second)
			} else if !c.loadFailed {
				if left := radioRemaining(c.deadline); left > 0 {
					delay = 5 * time.Second
					next = time.After(min(left, delay))
				} else if left := radioRemaining(c.uncertainUntil); left > 0 {
					next = time.After(min(left, 5*time.Second))
				} else if c.trial.RestoreAttempted || !c.recoveryTableAvailable() {
					// 已发过恢复命令或没有授权表，只短时复查迟到的回读。
					// 之后保持记录，等本机用户在系统设置确认后主动刷新。
					if rechecks < 4 {
						next = time.After(5 * time.Second << rechecks)
						rechecks++
					}
				} else {
					next = time.After(delay)
					delay = min(delay*2, 5*time.Minute)
				}
			}
		}
		c.mu.Unlock()
		select {
		case <-stop:
			c.mu.Lock()
			c.stopping = true
			if c.trial != nil {
				c.recover()
			}
			c.mu.Unlock()
			return
		case <-c.wake:
			delay = 5 * time.Second
			rechecks = 0
		case <-next:
		}
	}
}

// These records share a lock and a path, never their command formats.
func (p radioPending) valid() bool {
	if p.Modem != nil {
		return p.validModem()
	} else if !validCardBinding(p.ID) || p.Slot < 1 || p.Slot > 2 || p.WatchUntil < 0 ||
		!validCardMask(p.Before) || !validCardMask(p.Target) || p.Before^p.Target != radioNR ||
		(p.Peer != "" && !validCardBinding(p.Peer)) {
		return false
	}
	if p.Bridge {
		if p.RestoreAttempted || radioComparable(p.Before)&radioLTE == 0 ||
			p.Attempts < 0 || p.Attempts > cardAutoRestores || (p.Attempts == 0) != (p.WatchUntil > 0) ||
			p.Peer == p.ID || (p.Peer == "" && p.PeerBefore != 0) || (p.Peer != "" && !validCardMask(p.PeerBefore)) {
			return false
		}
	} else if p.PeerBefore != 0 || p.Attempts != 0 || p.HadData ||
		p.Before&radioLTE == 0 || p.Before&radioLTECA != 0 || p.Peer != "" && p.Before&radioNR == 0 {
		return false
	}
	return true
}
