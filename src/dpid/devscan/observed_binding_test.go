package devscan

import (
	"encoding/json"
	"testing"
	"time"
)

// 发布给 HTTP 的 IPv4 证据独立于 last_seen。旧客户端即使仍有 IPv6 活动，
// 转租后也不能凭借旧的 IPv4 或较新的活动时间再次认领该地址。
func TestObservedBindingTransfer(t *testing.T) {
	const ip = "192.168.43.101"
	const session = "1767225600000000010"
	tb := newTestTable()
	tb.SetAddressSession(session)
	read := func(mac string) Device {
		t.Helper()
		var rows map[string]Device
		if err := json.Unmarshal(tb.RenderObservedJSON(nil, nil, nil), &rows); err != nil {
			t.Fatal(err)
		}
		d := rows[mac]
		if d.IPv4Generation == 0 || d.IPv4Session != session || d.IPv4IfIndex != 7 {
			t.Fatalf("缺少地址代次、网卡或会话 %+v", d)
		}
		return d
	}
	claim := func(mac string, at time.Time) {
		e := ev(7, mac, ip, nudReachable, false)
		e.HasCacheInfo = true
		tb.Apply(e, at)
	}
	claim(macA, t0)
	a := read(macA)
	if a.IPv4Confirmed != t0.Unix() || a.IPv4Withdrawn {
		t.Fatalf("首次确认错误 %+v", a)
	}
	tb.Apply(ev(7, macA, "2001:db8::1", nudReachable, false), t0.Add(time.Second))
	if a := read(macA); a.IPv4Confirmed != t0.Unix() {
		t.Fatalf("IPv6 续期了 IPv4 %+v", a)
	}
	claim(macB, t0.Add(2*time.Second))
	old, b := read(macA), read(macB)
	if old.IP != "" || !old.IPv4Withdrawn || old.IPv4Generation <= a.IPv4Generation || old.IPv4Confirmed != 0 || b.IP != ip || b.IPv4Withdrawn || b.IPv4Confirmed != t0.Unix()+2 {
		t.Fatalf("转租错误 A=%+v B=%+v", old, b)
	}
	claim(macA, t0.Add(4*time.Second))
	fresh := read(macA)
	if fresh.IPv4Generation <= old.IPv4Generation || fresh.IPv4Withdrawn || fresh.IPv4Confirmed != t0.Unix()+4 {
		t.Fatalf("地址收回后沿用旧代次 %+v", fresh)
	}
}
