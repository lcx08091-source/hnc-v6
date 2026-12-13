package ifacehint

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDetectorFreshnessAcrossReaders620(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "hotspot_iface", "ap_fallback\n")
	stamp := tNow.Unix()
	fresh := fmt.Sprintf(`"schema":1,"ts":%d`, stamp)
	cases := []struct {
		fields string
		valid  bool
	}{
		{fresh + `,"iface":"ap_now"`, true},
		{fresh + `,"iface":"ap_now","method":"scan","ipv4":"10.2.0.1","authoritative":true`, true},
		{fresh + `,"iface":"ap_now","method":"none"`, false},
		{fresh + `,"iface":"ap9","iface":"ap_now"`, false},
		{fresh + `,"iface":"ap_now","authoritative":null`, false},
		{fmt.Sprintf(`"ts":%d,"iface":"ap_now"`, stamp), false},
		{fmt.Sprintf(`"schema":1,"ts":%d,"iface":"ap_now"`, stamp+1), false},
		{fmt.Sprintf(`"schema":1,"ts":%d,"iface":"ap_now"`, stamp-601), false},
	}
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) == nil {
		// 即使调用方给定更长窗口，旧开机的报告也不能作为当前证据。
		old := stamp - int64(info.Uptime) - 2
		write(t, dir, "iface_detect.json", fmt.Sprintf(`{"schema":1,"ts":%d,"iface":"ap_before"}`, old))
		if _, ok := ReadDetect(dir, tNow, time.Duration(info.Uptime+10)*time.Second); ok {
			t.Error("prior boot accepted")
		}
	}
	for _, tc := range cases {
		write(t, dir, "iface_detect.json", "{"+tc.fields+"}")
		iface, ok := ReadDetect(dir, tNow, FreshWindow)
		if ok != tc.valid || ok && iface != "ap_now" {
			t.Errorf("detector returned %q/%t for %s", iface, ok, tc.fields)
		}
		if _, _, ok := ReadAuthoritative(dir, tNow, FreshWindow); ok != tc.valid {
			t.Errorf("authoritative validity=%t for %s", ok, tc.fields)
		}
		want := "ap_fallback"
		if tc.valid {
			want = "ap_now"
		}
		if got, ok := Read(dir, tNow); !ok || got != want {
			t.Errorf("combined reader returned %q/%t, want %q for %s", got, ok, want, tc.fields)
		}
	}
	if err := os.Remove(filepath.Join(dir, "iface_detect.json")); err != nil {
		t.Fatal(err)
	}
	if iface, ok := Read(dir, tNow); !ok || iface != "ap_fallback" {
		t.Error("legacy hint compatibility lost")
	}
	if _, ok := ReadDetect(dir, tNow, FreshWindow); ok {
		t.Error("legacy hint promoted to verified detector result")
	}
}
func TestHintsRejectHardlinks620(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"iface_detect.json", "hotspot_iface"} {
		body := "ap7\n"
		if name == "iface_detect.json" {
			body = fmt.Sprintf(`{"schema":1,"ts":%d,"iface":"ap7"}`, tNow.Unix())
		}
		write(t, dir, name, body)
		if err := os.Link(filepath.Join(dir, name), filepath.Join(dir, name+".alias")); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := Read(dir, tNow); ok {
		t.Errorf("trusted linked hint %s", got)
	}
}
