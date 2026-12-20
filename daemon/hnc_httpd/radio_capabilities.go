package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"hnc.io/dpid/safeexec"
	"hnc_httpd/internal/qmibands"
)

// This is an explicit snapshot. The two sources have different scopes:
// Android reports RAT masks for a subscription, QRTR reports hardware band
// numbers and the presence of preference fields for an unbound modem client.
// Neither enables one of the write paths or changes their allowlists.
type radioAccess struct {
	State   string `json:"state"`
	Slot    int    `json:"slot,omitempty"`
	RAF     string `json:"radio,omitempty"`
	User    string `json:"user,omitempty"`
	Carrier string `json:"carrier,omitempty"`
}

type radioBandReport struct {
	Hardware  qmibands.State `json:"hardware"`
	LTE       []int          `json:"lte"`
	NR        []int          `json:"nr"`
	Policy    qmibands.State `json:"policy"`
	LTEPolicy bool           `json:"lte_policy"`
	SAPolicy  bool           `json:"sa_policy"`
	NSAPolicy bool           `json:"nsa_policy"`
}

type radioCapabilities struct {
	Access   radioAccess      `json:"access"`
	Platform string           `json:"platform"`
	Bands    *radioBandReport `json:"bands,omitempty"`
}

const bandWorkerArg = "-internal-radio-bands"

func radioPlatform(ctx context.Context, read radioTrialCommand) string {
	// Do not infer a platform from model numbers or the brand. On incomplete
	// or inconsistent properties the Android-only check still works.
	manufacturer, err := read(ctx, "getprop", "ro.soc.manufacturer")
	if err != nil || ctx.Err() != nil {
		return "unknown"
	}
	hardware, err := read(ctx, "getprop", "ro.hardware")
	if err != nil || ctx.Err() != nil {
		return "unknown"
	}
	hardware = strings.ToLower(hardware)
	switch strings.ToLower(manufacturer) {
	case "qti", "qualcomm", "qualcomm technologies, inc":
		if hardware == "qcom" {
			return "qualcomm"
		}
	case "mediatek", "mtk":
		if hardware == "mtk" || hardware == "mediatek" || len(hardware) == 6 && strings.HasPrefix(hardware, "mt") && strings.Trim(hardware[2:], "0123456789") == "" {
			return "mediatek"
		}
	}
	return "unknown"
}

// Run only as a separate process. Linux QRTR can wait for transmit credits
// inside the driver despite MSG_DONTWAIT. The parent owns the outer deadline,
// process group and output pipe. There are no user-supplied parameters.
func radioBandWorker() int {
	if runtime.GOOS != "android" || os.Geteuid() != 0 {
		return 1
	}
	ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
	defer done()
	if radioPlatform(ctx, androidRadioCmd) != "qualcomm" {
		return 1
	}
	r := qmibands.Inspect(ctx)
	raw, err := json.Marshal(radioBandReport{
		Hardware: r.Hardware, LTE: r.LTE, NR: r.NR, Policy: r.Policy,
		LTEPolicy: r.LTEPolicy, SAPolicy: r.SAPolicy, NSAPolicy: r.NSAPolicy,
	})
	if err != nil {
		return 1
	}
	if _, err := os.Stdout.Write(raw); err != nil {
		return 1
	}
	return 0
}

func validBandState(s qmibands.State) bool {
	switch s {
	case qmibands.Observed, qmibands.Timeout, qmibands.Missing, qmibands.Denied,
		qmibands.Busy, qmibands.Ambiguous, qmibands.Invalid, qmibands.Unavailable:
		return true
	}
	return false
}

func validBandNumbers(bands []int, maxBand int) bool {
	last := 0
	for _, band := range bands {
		if band <= last || band > maxBand {
			return false
		}
		last = band
	}
	return true
}

func decodeRadioBands(raw []byte) radioBandReport {
	var b radioBandReport
	if len(raw) > 4096 || json.Unmarshal(raw, &b, json.RejectUnknownMembers(true)) != nil ||
		!validBandState(b.Hardware) || !validBandState(b.Policy) ||
		!validBandNumbers(b.LTE, 256) || !validBandNumbers(b.NR, 512) ||
		(b.Hardware == qmibands.Observed) != (len(b.NR)+len(b.LTE) > 0) ||
		(b.Policy == qmibands.Observed) != (b.LTEPolicy || b.SAPolicy || b.NSAPolicy) ||
		b.Hardware != qmibands.Observed && b.Policy != qmibands.Unavailable {
		return radioBandReport{Hardware: qmibands.Invalid, Policy: qmibands.Unavailable}
	}
	return b
}

func collectRadioBands(ctx context.Context, makeCmd func(context.Context) *exec.Cmd) radioBandReport {
	hard, cancel := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer cancel()
	cmd := hardenCmd(makeCmd(hard))
	cmd.WaitDelay = 250 * time.Millisecond
	out, over, err := safeexec.Capture(hard, cmd, 4096, false)
	if err != nil || over || hard.Err() != nil {
		b := radioBandReport{Hardware: qmibands.Unavailable, Policy: qmibands.Unavailable}
		if errors.Is(hard.Err(), context.DeadlineExceeded) {
			b.Hardware = qmibands.Timeout
		}
		return b
	}
	return decodeRadioBands(out)
}

func decodeRadioAccess(raw string, success bool) radioAccess {
	unknown := radioAccess{State: "unconfirmed"}
	if len(raw) > 128 {
		return unknown
	}
	raw = strings.TrimSuffix(raw, "\n")
	if !success {
		switch raw {
		case "DENIED", "UNSUPPORTED", "LOCKED", "CALL", "CHANGED", "UNCONFIRMED":
			return radioAccess{State: strings.ToLower(raw)}
		}
		return unknown
	}
	f := strings.Split(raw, " ")
	if len(f) != 5 || f[0] != "HNC-POLICY-1" || f[1] != "1" && f[1] != "2" {
		return unknown
	}
	for _, v := range f[2:] {
		if !slices.Contains([]string{"LTE_NR", "LTE", "NR", "OTHER", "UNKNOWN", "DENIED", "UNSUPPORTED"}, v) {
			return unknown
		}
	}
	slot, _ := strconv.Atoi(f[1])
	return radioAccess{State: "sampled", Slot: slot, RAF: f[2], User: f[3], Carrier: f[4]}
}

func (s *server) androidAccess(parent context.Context) radioAccess {
	if runtime.GOOS != "android" || os.Geteuid() != 0 || !usbDexOK(s.surveyDex()) {
		return radioAccess{State: "unsupported"}
	}
	ctx, done := context.WithTimeout(parent, 4500*time.Millisecond)
	defer done()
	cmd := hardenCmd(exec.CommandContext(ctx, "/system/bin/app_process", "/", "io.hnc.applabel.RadioPolicy"))
	cmd.Env = append(hubSanitizedAndroidEnv(), "CLASSPATH="+s.surveyDex())
	cmd.WaitDelay = 250 * time.Millisecond
	b, over, err := safeexec.Capture(ctx, cmd, 128, false)
	if ctx.Err() != nil {
		return radioAccess{State: "timeout"}
	}
	if over {
		return radioAccess{State: "unconfirmed"}
	}
	if err != nil && !onlyRadioExit(err, 1) {
		return radioAccess{State: "unconfirmed"}
	}
	return decodeRadioAccess(string(b), err == nil)
}

func (s *server) readRadioCapabilities(ctx context.Context) radioCapabilities {
	return observeRadioCapabilities(ctx, s.androidAccess, androidRadioCmd, func(ctx context.Context) radioBandReport {
		return collectRadioBands(ctx, func(hard context.Context) *exec.Cmd {
			child := exec.CommandContext(hard, "/proc/self/exe", bandWorkerArg)
			child.Env = hubSanitizedAndroidEnv()
			return child
		})
	})
}

func observeRadioCapabilities(ctx context.Context, access func(context.Context) radioAccess, read radioTrialCommand, bands func(context.Context) radioBandReport) radioCapabilities {
	r := radioCapabilities{Access: access(ctx), Platform: "unknown"}
	// If Android cannot establish a foreground local session with an active
	// card, stop here. Never use QRTR to infer the missing card's RAT masks.
	if r.Access.State != "sampled" || ctx.Err() != nil {
		return r
	}
	r.Platform = radioPlatform(ctx, read)
	if r.Platform == "qualcomm" && ctx.Err() == nil {
		b := bands(ctx)
		r.Bands = &b
	}
	return r
}

func (s *server) apiRadioCapabilities(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.requireMutationN(s.handleRadioCapabilities, 128)(w, r)
}

func (s *server) handleRadioCapabilities(w http.ResponseWriter, r *http.Request) {
	if !radioRequest(w, r, &struct{}{}) || s.rejectExpiredAction(w, r) {
		return
	}
	fail := func(code int, detail string) {
		writeActionResp(w, code, actionResp{Error: "radio capabilities unavailable", Detail: detail})
	}
	a := &s.radioAPI
	if !a.preferenceMu.TryLock() {
		fail(409, "网络操作进行中，请稍候")
		return
	}
	defer a.preferenceMu.Unlock()
	if !a.assessmentMu.TryLock() {
		fail(409, "正在评估本机网络，请稍候")
		return
	}
	defer a.assessmentMu.Unlock()
	if !s.surveyIdle() || r.Context().Err() != nil {
		fail(409, "请先退出模拟模式或确认网络偏好已恢复")
		return
	}
	if time.Now().Before(a.nextCapabilities) {
		fail(429, "两次能力核对至少间隔 30 秒")
		return
	}
	read := a.capabilitiesHook
	if read == nil {
		read = s.readRadioCapabilities
	}
	parent, release := httpCommands.acquire()
	defer release()
	ctx, done := context.WithTimeout(r.Context(), 14*time.Second)
	defer done()
	stop := context.AfterFunc(parent, done)
	defer stop()
	if parent.Err() != nil || ctx.Err() != nil {
		fail(409, "服务即将停止")
		return
	}
	a.nextCapabilities = time.Now().Add(30 * time.Second)
	result := read(ctx)
	if ctx.Err() != nil || parent.Err() != nil || s.draining.Load() {
		fail(503, "本次核对已中断，未采用结果")
		return
	}
	// The existing HTTP encoder emits null for nil slices. Always give the
	// panel two arrays, including failures and single-RAT modem reports.
	if result.Bands != nil {
		b := *result.Bands
		if b.LTE == nil {
			b.LTE = []int{}
		}
		if b.NR == nil {
			b.NR = []int{}
		}
		result.Bands = &b
	}
	writeJSON(w, 200, map[string]any{"ok": true, "capabilities": result})
}
