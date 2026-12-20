package main

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"hnc.io/dpid/runfs"
)

// These two opt-ins are specific to the local hardware. Never import them
// from a configuration backup, or enable either feature on a malformed file.
type featureStatus struct {
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	Active    bool   `json:"active"`
	State     string `json:"state"`
	Detail    string `json:"detail"`
}

func featurePath(dir, feature string) (string, error) {
	if feature != "usb" && feature != "perf" {
		return "", errors.New("未知热点功能")
	}
	if err := backupDirCheck(filepath.Join(dir, "data"), false); err != nil {
		return "", err
	}
	return filepath.Join(dir, "data", feature+"_enabled"), nil
}

func loadFeatureFlag(dir, feature string) (bool, error) {
	path, err := featurePath(dir, feature)
	if err != nil {
		return false, err
	}
	b, err := runfs.ReadPublished(path, 2)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch string(b) {
	case "1\n":
		return true, nil
	case "0\n":
		return false, nil
	default:
		return false, errors.New("热点功能开关格式异常")
	}
}

func saveFeatureFlag(dir, feature string, enabled bool) error {
	path, err := featurePath(dir, feature)
	if err != nil {
		return err
	}
	if err := checkConfigWriteTarget(dir); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if st != nil {
		// A deliberate local save may repair a malformed flag, never a link or a large file.
		if !runfs.ValidRegular(st) || st.Size() > 64 {
			return errors.New("开关文件不可写")
		}
	}
	value := "0\n"
	if enabled {
		value = "1\n"
	}
	if _, err := runfs.PublishSnapshot(path, []byte(value), 0600, st); err != nil {
		return err
	}
	got, err := loadFeatureFlag(dir, feature)
	if err != nil {
		return err
	}
	if got != enabled {
		return errors.New("热点功能开关回读不一致")
	}
	return nil
}

func (s *server) featureStatus(key string) featureStatus {
	if s.featureStatusHook != nil {
		return s.featureStatusHook(key)
	}
	if key == "usb" {
		return s.usbAutoStatus()
	}
	return s.hotspotPerfStatus()
}

type featureView struct {
	OK       bool          `json:"ok"`
	Local    bool          `json:"local"`
	USB      featureStatus `json:"usb"`
	Perf     featureStatus `json:"perf"`
	Revision string        `json:"revision"`
}

// Only settings participate in optimistic concurrency. Thermal conditions,
// cable events and AP restarts are runtime facts, not user edits.
func (s *server) featureView(r *http.Request) featureView {
	u, p := s.featureStatus("usb"), s.featureStatus("perf")
	rev := sha256.Sum256([]byte(fmt.Sprintf("usb=%t perf=%t", u.Enabled, p.Enabled)))
	return featureView{true, isLoopbackRequest(r), u, p, fmt.Sprintf("%x", rev)}
}

func (s *server) apiHotspotFeatures(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		writeJSON(w, 200, s.featureView(r))
		return
	}
	s.requireMutationN(s.changeFeature, 1024)(w, r)
}

func (s *server) changeFeature(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRequest(r) {
		writeActionResp(w, 403, actionResp{Error: "local only", Detail: "只能在热点手机本机修改"})
		return
	}
	var p struct {
		Feature  string `json:"feature"`
		Enabled  *bool  `json:"enabled"`
		Revision string `json:"revision"`
	}
	b, err := io.ReadAll(r.Body)
	if err != nil || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || p.Enabled == nil || (p.Feature != "usb" && p.Feature != "perf") || p.Revision == "" {
		writeActionResp(w, 400, actionResp{Error: "bad params", Detail: "请重新读取热点功能设置"})
		return
	}
	if !s.featureWriteMu.TryLock() {
		writeActionResp(w, 409, actionResp{Error: "busy", Detail: "另一项操作仍在进行"})
		return
	}
	defer s.featureWriteMu.Unlock()
	if s.rejectExpiredAction(w, r) {
		return
	}
	if s.featureView(r).Revision != p.Revision {
		writeActionResp(w, 409, actionResp{Error: "conflict", Detail: "热点功能已变更，请重新读取"})
		return
	}
	// A status read can wait for an ongoing queue operation.
	if s.rejectExpiredAction(w, r) {
		return
	}
	switch {
	case s.featureSetHook != nil:
		err = s.featureSetHook(p.Feature, *p.Enabled)
	case p.Feature == "usb":
		err = s.setUSBAutoContext(r.Context(), *p.Enabled)
	default:
		err = s.setHotspotPerfContext(r.Context(), *p.Enabled)
	}
	view := s.featureView(r)
	if err != nil || (p.Feature == "usb" && view.USB.Enabled != *p.Enabled) || (p.Feature == "perf" && view.Perf.Enabled != *p.Enabled) {
		writeActionResp(w, 503, actionResp{Error: "not confirmed", Detail: "未能确认操作完成，请重读设置和运行状态"})
		return
	}
	writeJSON(w, 200, view)
}
