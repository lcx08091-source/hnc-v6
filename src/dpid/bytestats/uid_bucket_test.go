package bytestats

import (
	"fmt"
	"strings"
	"testing"
)

func TestNetstatsUIDCounterSets(t *testing.T) {
	row := func(uid int, set, tag string, rx, tx int) string {
		return fmt.Sprintf("  ident=[{type=MOBILE}] uid=%d set=%s tag=%s\n    NetworkStatsHistory: bucketDuration=600\n      st=1779451200 rb=%d rp=1 tb=%d tp=1\n", uid, set, tag, rx, tx)
	}
	for _, sets := range [][2]string{{"DEFAULT", "FOREGROUND"}, {"0", "1"}, {"default", "Foreground"}} {
		t.Run(sets[0], func(t *testing.T) {
			raw := "UID stats:\n  History since boot:\n" + row(10123, sets[0], "0x0", 79, 21) +
				row(10123, "DBG_VPN_IN", "0x0", 79, 21) + row(10123, sets[1], "0", 45, 55) +
				row(10123, "DBG_VPN_OUT", "0", 45, 55) + row(10123, "1001", "0", 50, 50) +
				row(10123, "UNKNOWN", "0", 1, 1) + row(10123, sets[0], "0xb", 99, 100) +
				row(-5, sets[0], "0", 11, 11)
			m, err := parseNetstats(strings.NewReader(raw))
			if err != nil || len(m) != 1 || m[10123].RxBytes != 124 || m[10123].TxBytes != 76 {
				t.Fatalf("只应累计无标签前后台桶 124/76，实际 %v，错误 %v", m, err)
			}
		})
	}
}

func TestNetstatsUIDHistoryScope(t *testing.T) {
	const header = "  ident=[{type=WIFI}] uid=10123 set=DEFAULT tag=0x0\n"
	const boot = "  History since boot:\n" + header + "    st=1779451200 rb=17 rp=1 tb=3 tp=1\n"
	const full = "  Complete history:\n" + header + "    st=1779451200 rb=34 rp=2 tb=6 tp=2\n"
	for _, tc := range []struct {
		data   string
		rx, tx uint64
	}{
		{boot, 17, 3},
		{full, 34, 6},
		{boot + full, 17, 3},
		{full + boot, 17, 3},
		{boot + "UID tag stats:\n" + full, 17, 3},
		{header + "    st=1779451200 rb=17 tb=3\n", 17, 3},
	} {
		m, err := parseNetstats(strings.NewReader("UID stats:\n" + tc.data))
		if err != nil || m[10123].RxBytes != tc.rx || m[10123].TxBytes != tc.tx {
			t.Errorf("期望 %d/%d，实际 %v，错误 %v，输入 %q", tc.rx, tc.tx, m, err, tc.data)
		}
	}
	for _, bad := range []string{"tb=", "tb=3x", "tb=3 tb=4", "tb=9223372036854775807"} {
		m, err := parseNetstats(strings.NewReader("UID stats:\n" + boot + "    st=1779451800 rb=17 rp=1 " + bad + "\n"))
		if err == nil || m != nil {
			t.Errorf("损坏计数 %q 被当作有效样本 %v", bad, m)
		}
	}
}

func TestNetstatsUIDSectionBoundaries(t *testing.T) {
	const first = "ident=[{type=WIFI, wifiNetworkKey=\"Cafe] uid=19999 set=0 tag=0\"}]\tuid=10123 set=0 tag=0 extra=[ok]\nst=1 rb=17 tb=3\n"
	const second = "ident=[{type=MOBILE}] uid=10124 set=1 tag=0x0\nst=1 rb=23 tb=5\n"
	// detail 允许大小写混用。坏 ident 和未知标题都必须断开上一条 UID。
	raw := "Dev stats:\n" + first + "Xt stats:\n" + second +
		"Uid stats:\ncomplete history:\n" + first + second +
		"history since boot:\n" + first + "ident=bad\nst=2 rb=100\n" +
		second + "Other:\nst=2 rb=100\nUIDTAG stats:\n" + first
	got, err := parseNetstats(strings.NewReader(raw))
	if err != nil || len(got) != 2 || got[10123] != (ByteCounts{RxBytes: 17, TxBytes: 3}) || got[10124] != (ByteCounts{RxBytes: 23, TxBytes: 5}) {
		t.Fatalf("不同 UID 的开机数据发生混淆 %v，错误 %v", got, err)
	}
}
