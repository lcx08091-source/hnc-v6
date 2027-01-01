package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 取消最后一台手选时立即撤掉手选标记。同一台仍有实时信号时，改由自动护航接管。
func TestExpressRemoveManualEscort(t *testing.T) {
	const a = "02:aa:bb:cc:dd:01"
	const b = "02:aa:bb:cc:dd:02"
	const url = "/api/v6/express"
	e, mux, _ := expressReady620(t)
	var active, call bool
	var marks [2]string
	e.signalHook = func(time.Time) []VectorExpressDeviceSignal {
		return []VectorExpressDeviceSignal{{MAC: a}, {MAC: b, HasLiveCall: call}}
	}
	e.nativeApplyFn = func(_ string, on bool, _ uint32, _ int) error { active = on; return nil }
	e.mangleApplyFn = func(v6 bool, payload string) error {
		i := 0
		if v6 {
			i = 1
		}
		marks[i] = payload
		return nil
	}
	check := func(state string, wantA, wantB bool) {
		t.Helper()
		e.WaitDataplaneIdle()
		resp := doV6JSONReq(t, mux, "GET", url, "")
		var got struct {
			State    string
			Escorted []string          `json:"escorted_macs"`
			Reasons  map[string]string `json:"escort_reasons"`
		}
		if resp.Code != 200 || json.Unmarshal(resp.Body.Bytes(), &got) != nil {
			t.Fatal(resp.Body.String())
		}
		if got.State != state || active != (wantA || wantB) || (got.Reasons[a] != "") != wantA || (got.Reasons[b] != "") != wantB || len(got.Escorted) != len(got.Reasons) {
			t.Fatalf("期望 %s A=%v B=%v，队列=%v 回读=%+v", state, wantA, wantB, active, got)
		}
		for family, payload := range marks {
			if strings.Contains(payload, "--mac-source "+a) != wantA || strings.Contains(payload, "--mac-source "+b) != wantB {
				t.Fatalf("族 %d 标记不符 %s", family, payload)
			}
		}
	}
	post := func(body, state string, wantA, wantB bool) {
		t.Helper()
		w := doV6JSONReq(t, mux, "POST", url, body)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		check(state, wantA, wantB)
	}
	both := `{"enabled":true,"auto_detect":false,"forced_macs":["` + a + `","` + b + `"],"expected_forced_macs":[]}`
	onlyB := `{"forced_macs":["` + b + `"],"expected_forced_macs":[]}`
	clear := `{"forced_macs":[],"expected_forced_macs":["` + b + `"]}`
	post(both, expressStateActive, true, true)
	post(`{"forced_macs":["`+b+`"],"expected_forced_macs":["`+a+`","`+b+`"]}`, expressStateActive, false, true)
	post(clear, expressStateIdle, false, false)
	post(onlyB, expressStateActive, false, true)
	post(`{"enabled":false}`, expressStateIdle, false, false)
	call = true
	post(`{"enabled":true,"auto_detect":true}`, expressStateActive, false, true)
	post(clear, expressStateActive, false, true)
	e.mu.Lock()
	last := e.lastRealtimeAt
	e.mu.Unlock()
	call = false
	e.Step(last.Add(60*time.Second-time.Nanosecond), e.signalHook(last))
	check(expressStateCooldown, false, true)
	e.Step(last.Add(60*time.Second), e.signalHook(last))
	check(expressStateIdle, false, false)
}
