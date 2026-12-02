package tcstats

import "testing"

func TestParseTCStatsText(t *testing.T) {
	sample := `
class htb 1:1 root rate 1000Mbit ceil 1000Mbit burst 1375b cburst 1375b
 Sent 987654321 bytes 654321 pkt (dropped 0, overlimits 0 requeues 0)
 backlog 0b 0p requeues 0
 lended: 0 borrowed: 0 giants: 0

class htb 1:100 parent 1:1 leaf 1100: prio 0 rate 20Mbit ceil 20Mbit burst 32Kb cburst 32Kb
 Sent 123456 bytes 789 pkt (dropped 12, overlimits 34 requeues 5)
 rate 19840Kbit 1420pps
 backlog 0b 0p requeues 5

class htb 1:2 parent 1:1 leaf 1002: prio 0 rate 5Mbit ceil 5Mbit burst 16Kb cburst 16Kb
 Sent 5242880 bytes 4096 pkts (dropped 99, overlimits 412, requeues 2)

class htb 1:9001 parent 1:2 prio 2 rate 1000Kbit ceil 1000Kbit burst 16Kb cburst 16Kb
 Sent 262144 bytes 210 pkt (dropped 7, overlimits 19 requeues 0)
`
	got := ParseClasses(sample)
	if len(got) != 4 {
		t.Fatalf("expected 4 HTB classes, got %d: %#v", len(got), got)
	}

	c100, ok := got["1:100"]
	if !ok {
		t.Fatalf("missing class 1:100")
	}
	if c100.CeilKbps != 20000 || c100.ParentID != "1:1" || c100.SentBytes != 123456 || c100.SentPkts != 789 || c100.Drops != 12 || c100.Overlimits != 34 || c100.Requeues != 5 {
		t.Fatalf("unexpected 1:100 stats: %+v", c100)
	}

	c2, ok := got["1:2"]
	if !ok {
		t.Fatalf("missing class 1:2")
	}
	if c2.SentBytes != 5242880 || c2.SentPkts != 4096 || c2.Drops != 99 || c2.Overlimits != 412 || c2.Requeues != 2 {
		t.Fatalf("unexpected 1:2 stats: %+v", c2)
	}

	cApp, ok := got["1:9001"]
	if !ok || cApp.ParentID != "1:2" || cApp.SentBytes != 262144 || cApp.Drops != 7 || cApp.Overlimits != 19 {
		t.Fatalf("unexpected 1:9001 app class stats: %+v (ok=%v)", cApp, ok)
	}
}
