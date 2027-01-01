package main

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPIEvidenceFlowScope(t *testing.T) {
	const a, b, srcA, srcB, remote = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "192.168.43.21", "192.168.43.22", "203.0.113.222"
	now := time.Now()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	m, n := output.NewIPAppMap(), output.NewIPNameTable()
	m.SetPath(filepath.Join(dir, "run/ip_app_map.json"))
	n.SetPath(filepath.Join(dir, "run/dpi_ipname.json"))
	m.Record(remote, "demo", "Demo", "video", now.Unix(), "tls", a)
	n.RecordDNS("demo.example", []string{remote}, 120, now, a)
	if err := m.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err := n.Flush(now); err != nil {
		t.Fatal(err)
	}
	srv := newServer(dir)
	apps, names := srv.loadIPApps(), srv.loadIPNames()
	if apps[remote].Client != a || names[remote].Client != a {
		t.Fatalf("owner lost %+v %+v", apps, names)
	}
	for _, c := range []string{a, b, output.SelfCaptureScope} {
		fa, fn := dpiFlowEvidence(c, srcA, remote, apps, names)
		if (fa[remote].ID == "demo") != (c == a) || (fn[remote].Name == "demo.example") != (c == a) {
			t.Errorf("unexpected reader %q %+v %+v", c, fa, fn)
		}
	}
	d := loadAppUsageDay(dir, "20260101")
	owner := map[string]string{srcA: a, srcB: b}
	ds := []appUsageDelta{{Src: srcA, Dst: remote, Up: 100}, {Src: srcB, Dst: remote, Up: 200}}
	if got := appUsageRecord(d, ds, owner, apps, names, now, 2); got != 300 {
		t.Fatalf("missing bytes %d", got)
	}
	h := d.Hours[strconv.Itoa(now.Hour())]
	if h[a+"|demo"][0] != 100 || h[b+"|"+appUnknownID][0] != 200 {
		t.Errorf("cross-client billing %+v", h)
	}
	nm := names[remote]
	nm.App = "demo"
	nm.Category = "video"
	names[remote] = nm
	if id, _, _, _ := fpLabel(&fpFlowRec{MAC: b, CIP: srcB, DIP: remote}, names); id != "" {
		t.Errorf("learned wrong app %s", id)
	}
	if id, _, _, _ := fpLabel(&fpFlowRec{MAC: a, CIP: srcA, DIP: remote}, names); id != "demo" {
		t.Errorf("missed app %s", id)
	}
	st := newIdentState()
	st.observe(now, nil, map[string]time.Time{"tcp|" + srcB + "|9876|" + remote + "|443": now}, func(string) bool { return false }, owner, apps, names)
	if len(st.starts[b]) != 0 {
		t.Error("co-occurrence learned app from other client")
	}
	nm.App = "conflict"
	names[remote] = nm
	if fa, fn := dpiFlowEvidence(a, srcA, remote, apps, names); fa != nil || fn != nil {
		t.Error("conflicting app IDs must be unknown")
	}
}

func TestDPIDelayedAttributionPreservesOriginalOwner(t *testing.T) {
	const a, b, src, remote = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "192.168.43.21", "203.0.113.222"
	now := time.Date(2026, 1, 1, 11, 59, 58, 0, time.UTC)
	key := "tcp|" + src + "|50001|" + remote + "|443"
	d := loadAppUsageDay(t.TempDir(), "20260101")
	st := newIdentState()
	st.pending[key] = &identPending{mac: a, dst: remote, start: now}
	dl := appUsageDelta{Src: src, Dst: remote, Up: 1234, Key: key}
	ix := &identCtx{st: st, now: now, owner: map[string]string{src: a}}
	if got := appUsageRecordIdent(d, []appUsageDelta{dl}, ix.owner, nil, nil, now, 2, ix); got != 0 {
		t.Fatalf("expected hold, got %d", got)
	}
	at := now.Add(identCoocWindow + time.Second)
	owners := map[string]string{src: b}
	apps := map[string]ipApp{remote: {ID: "new", Client: b}}
	ix = st.observe(at, nil, nil, func(string) bool { return false }, owners, apps, nil)
	if got := appUsageRecordIdent(d, nil, owners, apps, nil, at, 2, ix); got != 1234 {
		t.Errorf("lost held bytes, got %d", got)
	}
	h := d.Hours[strconv.Itoa(now.Hour())]
	if h[a+"|"+appUnknownID][0] != 1234 || h[b+"|new"][0] != 0 || len(d.Hours[strconv.Itoa(at.Hour())]) != 0 {
		t.Fatalf("DHCP transfer changed ownership of held bytes: %+v", h)
	}
}

func TestDPIFlowReuseRebuildsOwnership(t *testing.T) {
	const a, b, src, ip = "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02", "192.168.43.21", "203.0.113.222"
	now := time.Now()
	start := map[string]string{src: a}
	moved := map[string]string{src: b}
	ds := stableOwnerDeltas([]appUsageDelta{{Src: src, Dst: ip, Up: 1000}, {Src: "192.168.43.22", Up: 100}}, start, moved)
	if len(ds) != 1 || ds[0].Up != 100 {
		t.Fatalf("unsafe DHCP delta %+v", ds)
	}
	ent := ctEntry{Src: src, Dst: ip, Dport: 443, Sport: 50001, Proto: "tcp", UpB: 300, Acct: true}
	state := newFSState()
	state.observe(now, []ctEntry{ent}, nil, start, func(string, string) string { return "video" })
	ent.UpB = 900
	state.observe(now.Add(time.Second), []ctEntry{ent}, nil, moved, nil)
	row := state.flows[ent.key()]
	if row == nil || row.mac != b || row.cat != "" || len(row.samples) != 0 {
		t.Fatalf("old category/bytes carried across DHCP transfer: %+v", row)
	}
	store := fpFor(t.TempDir())
	store.mu.Lock()
	store.ingestLocked(1, []fpFlowRec{{MAC: a, CIP: src, DIP: ip, Dport: 443, Sport: 50001, Seq: 1, Ts: now.Unix(), Proto: "tcp", JA4: fptJA4A}}, nil, now)
	store.mu.Unlock()
	if fa, _ := store.attribute(ent.key(), nil, nil, now, a); fa.JA4 != fptJA4A {
		t.Fatalf("valid fingerprint missing %+v", fa)
	}
	if fa, _ := store.attribute(ent.key(), nil, nil, now, b); fa.JA4 != "" {
		t.Fatalf("stale fingerprint leaked after DHCP transfer %+v", fa)
	}
}
