//go:build linux || android

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	graceMAC620 = "aa:bb:cc:00:00:05"
	graceHdr620 = "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=3 ifbindex=9"
)

func limitGraceFixture(t *testing.T) (string, string) {
	t.Helper()
	t.Setenv("HNC_V6_GRACE", "")
	t.Setenv("HNC_V6_MAX_ADDRS", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "run", "v6", graceMAC620)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

func TestLimitV6GraceOwnershipAndAge(t *testing.T) {
	dir, path := limitGraceFixture(t)
	// 当前地址、换主、冲突、宽限最后一秒、到期、未来时间和重复拼写。
	snap := graceHdr620 + "\nfd42::7 800\nfd42::5 999\nfd42::6 999\n" +
		"fd42::1 701\nfd42::2 700\nfd42::3 1001\nfd42:0000::1 710\n2408:1::8 701\n"
	writeFileT(t, path, snap)
	live := []string{"fd42::7", "fd42:0::7"}
	occupied := map[string]bool{"fd42::5": true, "fd42::6": true, "fd42::7": true}
	check := func(now int64, taken map[string]bool, want ...string) {
		t.Helper()
		got, err := limitV6GraceAt(dir, "wlan2", graceMAC620, 3, 9, 5, live, taken, now)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("t=%d got %v (%v), want %v", now, got, err, want)
		}
	}
	check(1000, occupied, "2408:1::8", "fd42::1", "fd42::7")
	check(1000, nil, "fd42::7")
	t.Setenv("HNC_V6_GRACE", "290")
	check(1000, occupied, "fd42::7")
	t.Setenv("HNC_V6_GRACE", "0")
	check(999, occupied, "fd42::7")
	if got, err := os.ReadFile(path); err != nil || string(got) != snap || live[1] != "fd42:0::7" {
		t.Fatalf("核验不应刷新快照或修改实时清单: %q, %v, %v", got, live, err)
	}
}

func TestLimitV6GraceGeneration(t *testing.T) {
	dir, path := limitGraceFixture(t)
	const up = "#hnc_v6 iface=wlan2 mark=5 ing=1 ifindex=0 ifbindex=9"
	for _, tc := range []struct {
		header string
		keep   bool
	}{
		{graceHdr620, true},
		{up + " apindex=3", true},
		{up + " apindex=4", false},
		{up, false},
		{"#hnc_v6 iface=wlan2 mark=5 ing=1", false},
		{strings.Replace(graceHdr620, "wlan2", "wlan3", 1), false},
		{strings.Replace(graceHdr620, "mark=5", "mark=8", 1), false},
		{strings.Replace(graceHdr620, "ing=1", "ing=0", 1), false},
		{strings.Replace(graceHdr620, "ifindex=3", "ifindex=4", 1), false},
		{strings.Replace(graceHdr620, "ifbindex=9", "ifbindex=10", 1), false},
		{graceHdr620 + " mark=7", false},
	} {
		writeFileT(t, path, tc.header+"\nfd42::5 999\n")
		want := []string{"fd42::7"}
		if tc.keep {
			want = []string{"fd42::5", "fd42::7"}
		}
		got, err := limitV6GraceAt(dir, "wlan2", graceMAC620, 3, 9, 5, []string{"fd42::7"}, map[string]bool{}, 1000)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("header %q got %v (%v), want %v", tc.header, got, err, want)
		}
	}
	got, err := limitV6GraceAt(dir, "wlan2", "aa:bb:cc:00:00:06", 3, 9, 5, nil, map[string]bool{}, 1000)
	if err != nil || len(got) != 0 {
		t.Fatalf("使用其他 MAC 的快照: %v (%v)", got, err)
	}
}

func TestLimitV6GraceCapacity(t *testing.T) {
	dir, path := limitGraceFixture(t)
	var live []string
	for i := 1; i <= 17; i++ {
		live = append(live, fmt.Sprintf("fd42::%x", i))
	}
	if got, err := limitV6Grace(dir, "wlan2", graceMAC620, 3, 9, 5, live, map[string]bool{}); err == nil || got != nil {
		t.Fatalf("实时地址超限时不能静默裁剪: %v, %v", got, err)
	}
	t.Setenv("HNC_V6_MAX_ADDRS", "3")
	writeFileT(t, path, graceHdr620+"\nfd42::3 990\nfd42::1 980\nfd42::2 990\nfd42::4 999\n")
	got, err := limitV6GraceAt(dir, "wlan2", graceMAC620, 3, 9, 5, []string{"fd42::9"}, map[string]bool{}, 1000)
	if err != nil || !slices.Equal(got, []string{"fd42::2", "fd42::4", "fd42::9"}) {
		t.Fatalf("实时地址优先，然后按最近时间和同秒地址排序: %v, %v", got, err)
	}
	for _, cap := range []string{"0", "257", "bad"} {
		t.Setenv("HNC_V6_MAX_ADDRS", cap)
		if _, err := limitV6Grace(dir, "wlan2", graceMAC620, 3, 9, 5, nil, nil); err == nil {
			t.Errorf("接受非法上限 %q", cap)
		}
	}
}

func TestLimitV6GraceInvalidEvidence(t *testing.T) {
	dir, path := limitGraceFixture(t)
	reject := func() {
		t.Helper()
		if got, err := limitV6GraceAt(dir, "wlan2", graceMAC620, 3, 9, 5, nil, map[string]bool{}, 1000); err == nil || got != nil {
			t.Errorf("接受无效快照或返回了部分结果: %v, %v", got, err)
		}
	}
	for _, bad := range []string{"fd42::6", "fd42::6 -1", "fd42::6 999 extra", "fe80::1 999", "192.0.2.1 999", strings.Repeat(" ", 16<<10)} {
		writeFileT(t, path, graceHdr620+"\nfd42::5 999\n"+bad+"\n")
		reject()
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	writeFileT(t, other, graceHdr620+"\nfd42::5 999\n")
	if err := os.Symlink(other, path); err != nil {
		t.Fatal(err)
	}
	reject()
}
