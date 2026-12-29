package capture

import (
	"bytes"
	"net"
	"testing"
	"time"
)

type addressCase650 struct {
	name     string
	packet   []byte
	parse    func([]byte, time.Time) (Event, ParseResult)
	src, dst net.IP
	raw      bool
}

func addressCases650() []addressCase650 {
	v4a, v4b := net.ParseIP("192.168.43.10"), net.ParseIP("192.0.2.2")
	v6a, v6b := net.ParseIP("2001:db8:1::10"), net.ParseIP("2001:db8:2::2")
	v4 := ipv4UDP(clientMAC, v4a, v4b, 40000, 40001, []byte("hello"))
	v6 := ipv6UDP(clientMAC, v6a, v6b, 40000, 40001, []byte("hello"))
	return []addressCase650{
		{"EthernetIPv4", v4, parsePacket, v4a, v4b, false},
		{"EthernetIPv6", v6, parsePacket, v6a, v6b, false},
		{"RawIPv4", bytes.Clone(v4[14:]), parseRawIPPacket, v4a, v4b, true},
		{"RawIPv6", bytes.Clone(v6[14:]), parseRawIPPacket, v6a, v6b, true},
	}
}

func TestEventAddresses650(t *testing.T) {
	defer SetHotspotNets(getHotspotNets())
	SetHotspotNets(nil)
	ts := time.Unix(12345, 0)
	for _, tc := range addressCases650() {
		t.Run(tc.name, func(t *testing.T) {
			ev, res := tc.parse(tc.packet, ts)
			if res != ParseOK || ev.Kind != EventFlow || ev.IsIPv6 != (tc.src.To4() == nil) {
				t.Fatal("普通 UDP 事件解析失败")
			}
			var srcMAC, dstMAC []byte
			if !tc.raw {
				dstMAC, srcMAC = bytes.Clone(tc.packet[:6]), bytes.Clone(tc.packet[6:12])
			}
			// 模拟下一次读取覆盖原缓冲。新事件的字段也不能指向旧事件。
			next, res := tc.parse(tc.packet, ts)
			if res != ParseOK {
				t.Fatal("再次解析失败")
			}
			clear(tc.packet)
			clear(next.SrcIP)
			clear(next.DstIP)
			clear(next.SrcMAC)
			clear(next.DstMAC)
			for _, pair := range []struct {
				got, want []byte
			}{
				{ev.SrcIP, tc.src}, {ev.DstIP, tc.dst}, {ev.SrcMAC, srcMAC}, {ev.DstMAC, dstMAC},
				{ev.ClientIP, tc.src}, {ev.RemoteIP, tc.dst}, {ev.ClientMAC, srcMAC}, {ev.RemoteMAC, dstMAC},
			} {
				if !bytes.Equal(pair.got, pair.want) || (pair.got == nil) != (pair.want == nil) || cap(pair.got) != len(pair.want) {
					t.Errorf("地址或容量改变，得到 %x 容量 %d，期望 %x 容量 %d", pair.got, cap(pair.got), pair.want, len(pair.want))
				}
			}
		})
	}
}

func TestEventAddressAllocations650(t *testing.T) {
	for _, tc := range addressCases650() {
		t.Run(tc.name, func(t *testing.T) {
			ts := time.Unix(12345, 0)
			if n := testing.AllocsPerRun(100, func() {
				_, _ = tc.parse(tc.packet, ts)
			}); n > 1 {
				t.Errorf("普通事件每次分配 %v 次，期望至多一次", n)
			}
		})
	}
}

func BenchmarkEventAddresses650(b *testing.B) {
	for _, tc := range addressCases650() {
		b.Run(tc.name, func(b *testing.B) {
			ts := time.Unix(12345, 0)
			b.ReportAllocs()
			for b.Loop() {
				ev, res := tc.parse(tc.packet, ts)
				if res != ParseOK || ev.Kind != EventFlow {
					b.Fatal("普通 UDP 事件解析失败")
				}
			}
		})
	}
}
