package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

const radioTrialDuration = time.Minute

// Token 只用于绑定同一时刻的数据卡及用户偏好，不能替代本机身份鉴权。
// 接口只展示用户偏好。驻留和速率必须通过另外的实时评估观察。
type radioPreferenceStatus struct {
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
	WatchUntil int64  `json:"watch_until,omitempty"` // 进程重启时仍需留意未回执的迟到写入
	ID         string `json:"id"`
	Slot       int    `json:"slot"`
	Before     int    `json:"before"`
	Target     int    `json:"target"`
	Peer       string `json:"peer,omitempty"` // 仅 30 秒验证保存副卡映射与原偏好的摘要
}

type radioTrialController struct {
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
	uncertainUntil time.Time
	loadFailed     bool
}

func newRadioTrialController(dir string) *radioTrialController {
	c := &radioTrialController{dir: dir, run: androidRadioCmd, profiles: verifiedRadioFirmware, validation: validationRadioFirmware, settings: runtime.GOOS == "android" && os.Geteuid() == 0, wake: make(chan struct{}, 1)}
	c.loadFailed = c.load() != nil
	return c
}

func (c *radioTrialController) path() string {
	return filepath.Join(c.dir, "data", "radio_trial.pending")
}

var errRadioJournal = errors.New("蜂窝恢复记录异常，请在系统设置核对")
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
	b, err := runfs.ReadRegular(c.path(), 1024)
	var p radioPending
	if err != nil || !runfs.StillSource(c.path(), st) || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil {
		return errRadioJournal
	}
	id, err := hex.DecodeString(p.ID)
	if err != nil || len(id) != 32 || p.Slot < 1 || p.Slot > 2 || p.Before&radioLTE == 0 || p.Before&^radioKnownMask != 0 || p.Before&(1<<18) != 0 || p.Before^p.Target != radioNR {
		return errRadioJournal
	}
	if p.Peer != "" {
		peer, err := hex.DecodeString(p.Peer)
		if err != nil || len(peer) != 32 || p.Before&radioNR == 0 {
			return errRadioJournal
		}
	}
	c.trial, c.written = &p, st
	if p.WatchUntil > 0 {
		// 仅当重启后的第一次回读仍为旧值时保留观察窗口，不续期或重放操作。
		now := time.Now()
		c.uncertainUntil = now.Add(min(time.UnixMilli(p.WatchUntil).Sub(now), radioTrialDuration))
	}
	return nil
}

func (c *radioTrialController) save(p radioPending) error {
	if checkConfigWriteTarget(c.dir) != nil || backupDirCheck(filepath.Dir(c.path()), false) != nil {
		return errRadioJournal
	}
	b, err := json.Marshal(p)
	if err != nil {
		return errRadioJournal
	}
	st, err := runfs.PublishSnapshot(c.path(), b, 0600, nil)
	if err != nil {
		return errRadioJournal
	}
	c.trial, c.written = &p, st
	// 发布后读回，写入失败时绝不进入基带控制路径。
	verification := radioTrialController{dir: c.dir}
	if verification.load() != nil || verification.trial == nil || *verification.trial != p || !os.SameFile(st, verification.written) {
		c.loadFailed = true
		return errRadioJournal
	}
	return nil
}

func (c *radioTrialController) ownsRecord() bool {
	return c.written != nil && backupDirCheck(filepath.Dir(c.path()), false) == nil && runfs.StillSource(c.path(), c.written)
}

// 返回成功后才允许 UI 展示“保留”。若停机时删除未同步，将无法区分
// 已确认保留和仍需恢复，应给出明确的不确定状态。
func (c *radioTrialController) clear() bool {
	if !c.ownsRecord() || os.Remove(c.path()) != nil {
		return false
	}
	c.trial, c.written, c.token, c.deadline = nil, nil, "", time.Time{}
	c.uncertainUntil = time.Time{}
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

func (c *radioTrialController) pendingStatus(r radioReading) radioPreferenceStatus {
	p := c.trial
	if p == nil || c.loadFailed {
		return c.status("conflict", errRadioJournal.Error(), r)
	}
	if r.id != p.ID || r.slot != p.Slot {
		r = radioReading{}
	}
	c.current = r
	if c.token == "" {
		c.token = radioChallenge()
	}
	v := c.status("recovering", "偏好恢复尚未核实，请保持原数据卡并在系统设置中核对。", r)
	v.Slot = p.Slot
	v.Verifying = p.Peer != ""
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
	return r.reversible && r.id == p.ID && r.slot == p.Slot && r.mask == p.Target && r.idle && r.active && r.connected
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
	if err != nil {
		return c.status("unavailable", errRadioRead.Error()+"，可在系统设置中查看。", r)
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
	if r != c.offer || c.token == "" || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 {
		c.offer, c.token, c.offeredAt = r, radioChallenge(), time.Now()
	}
	v := c.status("ready", "只切换是否允许 5G，保留其余制式。切换时热点可能短时断网。", r)
	v.CanTrial, v.Token = true, c.token
	return v
}

func (c *radioTrialController) start(ctx context.Context, enable, verify bool) (radioPreferenceStatus, error) {
	before := c.offer
	validMode := c.verifyOffer == verify && (verify && !enable || !verify && !before.validationOnly)
	c.token, c.verifyOffer = "", false
	if !validMode || !before.reversible || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 || (before.mask&radioNR != 0) == enable {
		return c.status("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	r, err := c.read(ctx)
	if err != nil || r != before || !r.active || !r.idle || !r.connected || ctx.Err() != nil {
		return c.status("conflict", errRadioStale.Error(), r), errRadioStale
	}
	p := radioPending{ID: r.id, Slot: r.slot, Before: r.mask, Target: r.mask ^ radioNR}
	duration := radioTrialDuration
	if verify {
		p.Peer = r.peerKey()
		if p.Peer == "" {
			return c.status("conflict", errRadioStale.Error(), r), errRadioStale
		}
		duration = radioVerifyDuration
	}
	p.WatchUntil = time.Now().Add(duration).UnixMilli()
	if err = c.save(p); err != nil {
		return c.status("conflict", err.Error(), r), err
	}
	if (verify && !c.peerMatches(ctx, r, p.Peer)) || !c.sameUser(ctx, r) || radioRemaining(c.offeredAt.Add(radioTrialDuration)) <= 0 {
		return c.finish("conflict", errRadioStale.Error(), radioReading{}), errRadioStale
	}
	c.token = radioChallenge()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	c.deadline = time.Now().Add(duration)
	if !c.ownsRecord() || ctx.Err() != nil {
		return c.recover(), errRadioStale
	}
	if !c.set(ctx, r.slot, p.Target) {
		c.uncertainUntil = c.deadline
		return c.recover(), errors.New("未确认偏好写入")
	}
	got, err := c.read(ctx)
	if err != nil || !p.healthy(got) || verify && !c.peerMatches(ctx, got, p.Peer) || ctx.Err() != nil || radioRemaining(c.deadline) <= 0 {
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
	c.deadline = time.Time{}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	p := c.trial
	if p == nil || c.loadFailed || !c.ownsRecord() {
		c.loadFailed = true
		return c.status("conflict", errRadioJournal.Error(), radioReading{})
	}
	r, err := c.read(ctx)
	if err != nil || r.id != p.ID || r.slot != p.Slot || (r.validationOnly && p.Peer == "") {
		return c.pendingStatus(radioReading{})
	}
	switch r.mask {
	case p.Target:
		if !r.reversible || !r.idle || !c.sameUser(ctx, r) {
			return c.pendingStatus(radioReading{})
		}
		// 即使命令未确认也重新读回。只有用户偏好还等于本次写入值时才能恢复。
		if !c.ownsRecord() {
			c.loadFailed = true
			return c.status("conflict", errRadioJournal.Error(), r)
		}
		c.set(ctx, p.Slot, p.Before)
		r, err = c.read(ctx)
		if err != nil || !r.reversible || r.id != p.ID || r.mask != p.Before {
			return c.pendingStatus(radioReading{})
		}
	case p.Before:
		// 电话服务异步提交，超时后立刻读到原值不能证明设置请求已被撤销。
		if radioRemaining(c.uncertainUntil) > 0 {
			v := c.pendingStatus(r)
			v.Detail = "写入回执未知，暂时读到原值，仍在核对迟到的系统变更。"
			return v
		}
	default:
		return c.finish("conflict", "偏好已由系统或其他工具改动，未覆盖当前值。", r)
	}
	if p.Peer != "" {
		// 只还原原上网卡。即使副卡已变化，也绝不向副卡发出补偿写入。
		if !c.peerMatches(ctx, r, p.Peer) {
			return c.finish("conflict", "原上网卡偏好已恢复，副卡与原值未核对一致，请到系统设置检查。", r)
		}
		return c.finish("restored", "上网卡原偏好已恢复，副卡与验证前一致。实际驻留请重新评估。", r)
	}
	return c.finish("restored", "已回读原用户偏好，实际驻留请重新评估。", r)
}

func (c *radioTrialController) inspect(ctx context.Context, keep bool) radioPreferenceStatus {
	if radioRemaining(c.deadline) <= 0 {
		return c.recover()
	}
	r, err := c.read(ctx)
	p := c.trial
	if err != nil || !p.healthy(r) || (p.Peer != "" && !c.peerMatches(ctx, r, p.Peer)) || !c.ownsRecord() || ctx.Err() != nil || radioRemaining(c.deadline) <= 0 {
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
		return radioPreferenceStatus{}, errors.New("正在核对蜂窝状态，请稍后重试")
	}
	defer c.mu.Unlock()
	if c.stopping || ctx.Err() != nil || op != "restore" && (s.simActive() || s.draining.Load()) {
		return radioPreferenceStatus{}, errRadioStale
	}
	if runtime.GOOS == "android" && op != "restore" && c.trial == nil && s.CoreHub().AndroidBridgeBulkhead.CircuitState() == "open" {
		return c.status("unavailable", "系统服务暂时不可用，请稍后重试。", radioReading{}), nil
	}
	if op == "settings" && c.canOpenSettings() {
		c.token, c.last = "", nil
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
	if op != "state" && op != "check" && (token == "" || token != c.token) {
		return radioPreferenceStatus{}, errRadioStale
	}
	if c.trial != nil {
		switch op {
		case "state":
			// 恢复由独立后台任务处理。查询不额外触发系统写入。
			return c.pendingStatus(c.current), nil
		case "restore":
			return c.recover(), nil
		case "keep":
			if c.trial.Peer != "" {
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
	for {
		c.mu.Lock()
		var next <-chan time.Time
		if c.trial != nil && !c.loadFailed {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			v := c.inspect(ctx, false)
			cancel()
			if c.trial == nil {
				// 下次查询可区分自动恢复和用户在系统设置内另行修改。
				c.last, c.lastUntil = &v, time.Now().Add(5*time.Second)
			} else if !c.loadFailed {
				if left := radioRemaining(c.deadline); left > 0 {
					delay = 5 * time.Second
					next = time.After(min(left, delay))
				} else if left := radioRemaining(c.uncertainUntil); left > 0 {
					next = time.After(min(left, 5*time.Second))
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
		case <-next:
		}
	}
}
