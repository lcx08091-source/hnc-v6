package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDPIFlowSessionLeaseAndAge(t *testing.T) {
	dir := fptDir(t)
	st := fpFor(dir)
	now := time.Unix(1_800_000_000, 0)
	path := filepath.Join(dir, "run", "dpi_flows.json")
	write := func(session, generated int64, recs []fpFlowRec) {
		b, _ := json.Marshal(map[string]interface{}{"schema": 1, "boot": 1, "session": session, "generated_at": generated, "flows": recs})
		if err := os.WriteFile(path, b, 0644); err != nil {
			t.Fatal(err)
		}
		tm := now.Add(time.Duration(session) * time.Millisecond)
		if err := os.Chtimes(path, tm, tm); err != nil {
			t.Fatal(err)
		}
	}
	flows := &fptFlows{}
	for i, offset := range []int64{-700, 3600, 0} {
		flows.add(fptMAC1, "192.168.43.10", 30001+i, "203.0.113.9", 443, fptJA4A, "first.example", "example", "video", now.Unix()+offset)
	}
	write(1, now.Unix(), flows.recs)
	if fresh := st.tick(now, nil); len(fresh) != 1 || len(st.binds) != 1 || len(st.pairs) != 1 {
		t.Fatalf("ingested stale or future evidence: %d fresh, %d binds, %d pairs", len(fresh), len(st.binds), len(st.pairs))
	}
	write(2, now.Unix(), nil)
	if fresh := st.tick(now, nil); len(fresh) != 0 || len(st.binds) != 0 || len(st.pairs) != 0 {
		t.Fatal("AP reset kept previous five-tuples")
	}
	write(3, now.Unix()-700, flows.recs)
	if fresh := st.tick(now, nil); len(fresh) != 0 || len(st.binds) != 0 {
		t.Fatal("stale flow snapshot was reused")
	}
	write(4, now.Unix(), flows.recs)
	if fresh := st.tick(now, nil); len(fresh) != 1 || len(st.binds) != 1 {
		t.Fatal("fresh snapshot did not restore recognition")
	}
}
