package main

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"

	"hnc.io/dpid/runfs"
)

// 旧备份可能只保存启用开关。缺失字段继承基准值，显式 null、未知项和重复键须拒绝。
// 旧版温差不足一度的兼容处理只用于磁盘，不为新的保存请求改写用户输入。
func decodeThermoConfig(raw []byte, base ThermoCruiseConfig, disk bool) (ThermoCruiseConfig, error) {
	var fields map[string]json.RawMessage
	if jsonv2.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) == 0 {
		return base, errors.New("温控配置必须为非空且无重复项的 JSON 对象")
	}
	for _, v := range fields {
		if string(v) == "null" {
			return base, errors.New("温控配置不可为 null")
		}
	}
	c := base
	// 旧版完整配置可能缺开关。原读取器将这些开关视为关闭，升级不能意外开启。
	if disk && fields["stage1_temp_c"] != nil && fields["stage2_temp_c"] != nil && fields["low_bat_pct"] != nil {
		c.Enabled, c.Stage2ShaperEnabled = false, false
	}
	if err := jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)); err != nil {
		return base, errors.New("温控配置包含未知项或字段类型错误")
	}
	if disk && c.Stage1TempC >= 30 && c.Stage1TempC <= 70 && c.Stage2TempC >= c.Stage1TempC && c.Stage2TempC-c.Stage1TempC < 1.0-1e-6 {
		c.Stage2TempC = math.Max(32.0, math.Min(75.0, math.Round((c.Stage1TempC+1.0)*10)/10))
	}
	if msg := validThermoConfig(c); msg != "" {
		return base, errors.New(msg)
	}
	return c, nil
}

func readThermoConfig(path string) (ThermoCruiseConfig, os.FileInfo, error) {
	cfg := defaultThermoCruiseConfig()
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return cfg, nil, nil
	}
	if err != nil {
		return cfg, nil, err
	}
	if st.Size() > v6BackupMaxSingleFile {
		return cfg, nil, errors.New("温控配置超出大小上限")
	}
	b, err := runfs.ReadRegularTail(path, st, v6BackupMaxSingleFile)
	if err != nil {
		return cfg, nil, err
	}
	cfg, err = decodeThermoConfig(b, cfg, true)
	return cfg, st, err
}

// 构造时引擎尚未发布。其余调用均持有 cfgSaveMu，磁盘 I/O 不占用采样状态锁。
func (e *thermoCruiseEngine) loadThermoConfig() {
	if e.srv == nil || e.srv.hncDir == "" {
		return
	}
	cfg, _, err := readThermoConfig(e.configPath())
	e.mu.Lock()
	if err == nil {
		e.cfg = cfg
		e.evalSeq++
	}
	e.configErr = err
	e.mu.Unlock()
}

// 整机恢复持有同一把动作锁直到热重载完成。保存只在锁内读取磁盘基准，
// 候选值尚未通过原子替换、代次检查和回读时，巡检与 GET 继续使用已提交值。
func (s *server) saveThermoConfig(e *thermoCruiseEngine, raw []byte) (int, error) {
	if !s.actionMu.TryLock() {
		return http.StatusConflict, errors.New("其他配置操作正在进行，请刷新后重试")
	}
	defer s.actionMu.Unlock()
	e.cfgSaveMu.Lock()
	defer e.cfgSaveMu.Unlock()
	release, err := acquireConfigWriteLock(s.hncDir)
	if err != nil {
		return http.StatusServiceUnavailable, err
	}
	defer release()
	path := e.configPath()
	old, rev, err := readThermoConfig(path)
	if err != nil {
		return http.StatusServiceUnavailable, errors.New("原温控配置不可读，请先核对原件")
	}
	next, err := decodeThermoConfig(raw, old, false)
	if err != nil {
		return http.StatusBadRequest, err
	}
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return http.StatusInternalServerError, err
	}
	published, err := runfs.PublishSnapshot(path, b, 0600, rev)
	if err != nil {
		e.loadThermoConfig()
		return http.StatusInternalServerError, errors.New("温控配置写入失败或已被其他操作修改")
	}
	syncErr := syncBackupDir(filepath.Dir(path))
	got, err := runfs.ReadRegularTail(path, published, v6BackupMaxSingleFile)
	if err != nil || !bytes.Equal(b, got) {
		e.loadThermoConfig()
		return http.StatusInternalServerError, errors.New("温控配置回读不一致，请刷新确认")
	}
	e.mu.Lock()
	e.cfg, e.configErr = next, nil
	e.evalSeq++
	e.mu.Unlock()
	if syncErr != nil {
		return http.StatusInternalServerError, errors.New("温控配置已替换，目录同步失败，持久化未确认")
	}
	return http.StatusOK, nil
}
