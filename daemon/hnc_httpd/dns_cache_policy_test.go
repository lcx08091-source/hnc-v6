package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func dnsTestAnswerRR(owner string, typ uint16, ttl uint32, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(dnsEncodeName(owner), typ)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, ttl)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func TestDNSAliasCachePolicy(t *testing.T) {
	alias := dnsTestAnswerRR("alias.test", dnsTypeCNAME, 60, dnsEncodeName("step.test"))
	step := dnsTestAnswerRR("step.test", dnsTypeCNAME, 60, dnsEncodeName("end.test"))
	a := dnsTestAnswerRR("end.test", dnsTypeA, 60, []byte{192, 0, 2, 11})
	aaaa := dnsTestAnswerRR("end.test", dnsTypeAAAA, 60, net.ParseIP("2001:db8::11").To16())
	txt := dnsTestAnswerRR("end.test", dnsTypeTXT, 60, []byte{2, 'o', 'k'})
	wrong := dnsTestAnswerRR("other.test", dnsTypeA, 60, []byte{192, 0, 2, 12})
	for _, tc := range []struct {
		name    string
		typ     uint16
		answers [][]byte
		soa     bool
		ttl     int
		stale   bool
	}{
		{"A无结果", dnsTypeA, nil, true, 1, false},
		{"AAAA无结果", dnsTypeAAAA, nil, true, 1, false},
		{"CNAME无结果", dnsTypeCNAME, nil, true, 1, false},
		{"A别名无地址", dnsTypeA, [][]byte{alias, step}, true, 1, false},
		{"AAAA别名无地址", dnsTypeAAAA, [][]byte{alias, step}, true, 1, false},
		{"无SOA别名", dnsTypeA, [][]byte{alias}, false, 0, false},
		{"目标类型不同", dnsTypeAAAA, [][]byte{alias, step, a}, true, 1, false},
		{"地址属于其他域名", dnsTypeA, [][]byte{alias, step, wrong}, true, 1, false},
		{"直接查询CNAME", dnsTypeCNAME, [][]byte{alias}, true, 60, true},
		{"别名链A", dnsTypeA, [][]byte{alias, step, a}, true, 60, true},
		{"乱序别名链AAAA", dnsTypeAAAA, [][]byte{aaaa, step, alias}, true, 60, true},
		{"别名链TXT", dnsTypeTXT, [][]byte{alias, step, txt}, true, 60, true},
		{"别名链TXT无结果", dnsTypeTXT, [][]byte{alias, step}, true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := dnsBuildQuery(11, "alias.test", tc.typ, 0, false)
			q, _ := dnsParseQuery(b)
			resp := dnsReplyHeader(b, q, dnsRcodeNoError, len(tc.answers))
			for _, rr := range tc.answers {
				resp = append(resp, rr...)
			}
			if tc.soa {
				soa := buildTestSOAReply(b, q, dnsRcodeNoError, 120)
				binary.BigEndian.PutUint32(soa[len(soa)-4:], 1)
				binary.BigEndian.PutUint16(resp[8:10], 1)
				resp = append(resp, soa[q.QEnd:]...)
			}
			c := newDNSCache(8, 4096)
			key := dnsCacheKey(q)
			start := time.Unix(1800000000, 0)
			expire := start.Add(time.Duration(tc.ttl) * time.Second)
			c.put(key, resp, mustResp(t, resp), start)
			if tc.ttl > 0 {
				if r, _ := c.get(key, b, q, expire.Add(-time.Nanosecond)); r == nil {
					t.Fatal("过早失效")
				}
			}
			if r, _ := c.get(key, b, q, expire); r != nil {
				t.Fatalf("超过预期有效期 %d 秒", tc.ttl)
			}
			if stale, _ := c.getStale(key, b, q, expire); (stale != nil) != tc.stale {
				t.Fatalf("过期后保活不符合预期 %v", tc.stale)
			}
		})
	}
}

func TestDNSPortalNegativeFirstAndCachedTTL(t *testing.T) {
	addr := dnsLoopbackResponder(t, func(b []byte, q dnsQuery) []byte {
		rc := dnsRcodeNXDomain
		if strings.HasPrefix(q.QName, "nodata.") {
			rc = dnsRcodeNoError
		}
		ttl := uint32(120)
		if strings.Contains(q.QName, "short.") {
			ttl = 1
		}
		return buildTestSOAReply(b, q, rc, ttl)
	})
	f := newDNSForwarder()
	t.Cleanup(f.Close)
	f.SetUpstream(addr)
	for _, typ := range []uint16{dnsTypeA, dnsTypeAAAA} {
		for _, tc := range []struct {
			name string
			rc   int
			ttl  uint32
		}{
			{"connect.rom.miui.com", dnsRcodeNXDomain, 2},
			{"nodata.captive.apple.com", dnsRcodeNoError, 2},
			{"short.captive.apple.com", dnsRcodeNXDomain, 1},
			{"nodata.short.captive.apple.com", dnsRcodeNoError, 1},
			{"ordinary.test", dnsRcodeNXDomain, 120},
			{"nodata.ordinary.test", dnsRcodeNoError, 120},
		} {
			before := f.Stats()
			for id := uint16(1); id <= 2; id++ {
				b := dnsBuildQuery(id, tc.name, typ, 0, false)
				m := mustResp(t, f.handle(b, dnsTestClient, "udp"))
				if m.Rcode != tc.rc || !m.HaveSOA || m.NegTTL != tc.ttl || m.ID != id {
					t.Errorf("%s type=%d 第%d次应答码=%d 否定TTL=%d，期望%d", tc.name, typ, id, m.Rcode, m.NegTTL, tc.ttl)
				}
			}
			after := f.Stats()
			if after.Upstream-before.Upstream != 1 || after.Cached-before.Cached != 1 {
				t.Fatalf("%s 未命中缓存 %+v", tc.name, after)
			}
		}
	}
}

func TestDNSNegativeCacheRemainingTTL(t *testing.T) {
	start := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		name                                string
		rc                                  int
		soa, minimum, alias, age, remaining uint32
	}{
		{"SOA更短", dnsRcodeNXDomain, 10, 120, 0, 8, 2},
		{"MINIMUM更短", dnsRcodeNXDomain, 120, 10, 0, 8, 2},
		{"无地址", dnsRcodeNoError, 120, 10, 0, 8, 2},
		{"别名无地址", dnsRcodeNoError, 120, 10, 60, 8, 2},
		{"别名即将失效", dnsRcodeNXDomain, 120, 10, 4, 3, 1},
		{"否定缓存上限", dnsRcodeNXDomain, 900, 900, 0, 299, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := dnsBuildQuery(1, "alias.test", dnsTypeA, 0, false)
			q, _ := dnsParseQuery(b)
			resp := buildTestSOAReply(b, q, tc.rc, tc.soa)
			binary.BigEndian.PutUint32(resp[len(resp)-4:], tc.minimum)
			if tc.alias > 0 {
				binary.BigEndian.PutUint16(resp[6:8], 1)
				rr := dnsTestAnswerRR("alias.test", dnsTypeCNAME, tc.alias, dnsEncodeName("end.test"))
				resp = append(resp[:q.QEnd], append(rr, resp[q.QEnd:]...)...)
			}
			c := newDNSCache(8, 4096)
			key := dnsCacheKey(q)
			c.put(key, resp, mustResp(t, resp), start)
			at := start.Add(time.Duration(tc.age) * time.Second)
			raw, _ := c.get(key, b, q, at)
			got := mustResp(t, raw)
			if got.Rcode != tc.rc || got.NegTTL != tc.remaining {
				t.Errorf("缓存已用 %d 秒，客户端收到否定 TTL=%d，剩余应为 %d", tc.age, got.NegTTL, tc.remaining)
			}
			if tc.alias > 0 && (len(got.Answers) != 1 || got.Answers[0].TTL != tc.alias-tc.age) {
				t.Errorf("缓存改写了别名的独立有效期 %v", got.Answers)
			}
			if raw, _ := c.get(key, b, q, at.Add(time.Duration(tc.remaining)*time.Second)); raw != nil {
				t.Fatal("错误复用已失效的否定记录")
			}
		})
	}
}
