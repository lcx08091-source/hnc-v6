package main

import (
	"net"
	"testing"
)

func TestSelfProcTCPAmbiguousOwner(t *testing.T) {
	src, dst := net.ParseIP("192.0.2.1"), net.ParseIP("203.0.113.2")
	one := procTCPRow{lIP: src, lPort: 45000, rIP: dst, rPort: 443, uid: 10301}
	two := one
	two.uid = 10302
	two.lIP = net.ParseIP("192.0.2.2")
	if u, ok := matchProcTCPRows([]procTCPRow{two, one}, 45000, dst, 443, src); !ok || u != 10301 {
		t.Fatal("同端口不同源地址误认")
	}
	two.lIP = src
	if _, ok := matchProcTCPRows([]procTCPRow{one, two}, 45000, dst, 443, src); ok {
		t.Fatal("冲突 UID 被采用")
	}
}
