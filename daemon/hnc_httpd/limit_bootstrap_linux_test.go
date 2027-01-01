//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQuotaRestartAfterFirstSample(t *testing.T) {
	for _, mode := range []string{"global", "device", "unknown_baseline", "unmeasured", "first_alert", "policy_after_baseline"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 12, 16, 20, 0, 0, time.UTC))
			global := mode == "global" || mode == "first_alert"
			if global {
				writeFileT(t, filepath.Join(r.dir, "data/alerts_config.json"), `{"enabled":true,"monthly_quota":{"enabled":true,"limit_bytes":1073741824,"warn_at_pct":80}}`)
			}
			if mode == "device" {
				r.quota(tMAC, "monthly_gb", "1")
			}
			feed := func(b int64) {
				extra := fmt.Sprintf(`,"rx_bytes":%d,"tx_bytes":0`, b)
				if b < 0 {
					extra = ""
				}
				r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"stats_binding":"read1","stats_at_ms":%d%s}}`, tMAC, r.now.Unix(), r.now.UnixMilli(), extra), true)
			}
			if mode != "first_alert" {
				r.snapshot([]byte("{}"), true)
			}
			var old int64
			if mode == "unknown_baseline" {
				old = 5000
			}
			if mode == "unmeasured" {
				old = -1
			}
			feed(old)
			if mode == "policy_after_baseline" {
				r.quota(tMAC, "monthly_gb", "1")
			}
			r.newCtl()
			if mode == "unmeasured" {
				feed(0)
			}
			feed(max(old, 0) + bytesPerGB)
			month, status := r.month(1)
			got := gqAlerts(r.ctlFixture)
			if month.RX != bytesPerGB || global && (len(got) != 1 || !strings.Contains(got[0], `"warn_level":"over"`)) || (mode == "unknown_baseline" || mode == "unmeasured") != (status == "partial") || (mode == "device" || mode == "policy_after_baseline") != r.rules[tMAC].Blocked {
				t.Errorf("重启后应计满 1 GiB，实际 %+v %s，拦截=%t 告警=%v", month, status, r.rules[tMAC].Blocked, got)
			}
		})
	}
}

func TestQuotaBootstrapFailure(t *testing.T) {
	for _, fail := range []string{"state", "policy"} {
		t.Run(fail, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2027, 1, 14, 12, 0, 0, 0, time.UTC))
			r.sample(0, 0)
			path := r.c.statePath()
			if fail == "policy" {
				path = r.c.policyPath()
			}
			save := path + ".fixture"
			if e := os.Rename(path, save); e != nil && !os.IsNotExist(e) {
				t.Fatal(e)
			}
			if e := os.Mkdir(path, 0700); e != nil {
				t.Fatal(e)
			}
			set := func() actionResp {
				return r.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"})
			}
			v := set()
			if v.OK || v.Error != "write failed" || r.c.policies[tMAC] != nil {
				t.Fatalf("未能保存 %s 时不能回报成功或保留新配额 %+v", fail, v)
			}
			if e := os.Remove(path); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(save, path); e != nil && !os.IsNotExist(e) {
				t.Fatal(e)
			}
			if v := set(); !v.OK {
				t.Fatal(v)
			}
			r.newCtl()
			r.sample(bytesPerGB, 0)
			m, status := r.month(1)
			if !r.rules[tMAC].Blocked || m.RX != bytesPerGB || status != "ok" {
				t.Fatalf("重试重启后不应丢失基线 %+v 计量 %s", m, status)
			}
		})
	}
}
