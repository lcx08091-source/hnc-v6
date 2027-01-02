package output

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func selfSocketFixture(t *testing.T) (*SelfAttribAggregator, string) {
	t.Helper()
	oldSources, oldList, oldNetwork, oldExclude := selfAttribProcNetSources, packagesListPath, sysClassNetDir, flywheelExcludeFile
	t.Cleanup(func() {
		selfAttribProcNetSources, packagesListPath, sysClassNetDir, flywheelExcludeFile = oldSources, oldList, oldNetwork, oldExclude
		resetDynamicVPNConduitCacheForTest()
	})
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	packagesListPath = filepath.Join(dir, "packages.list")
	sysClassNetDir = filepath.Join(dir, "net")
	flywheelExcludeFile = filepath.Join(dir, "exclude.json")
	selfAttribProcNetSources = []procNetSource{{"tcp", filepath.Join(dir, "tcp"), false}, {"tcp", filepath.Join(dir, "tcp6"), true}, {"udp", filepath.Join(dir, "udp"), false}}
	selfFixtureWrite(t, "packages.list", "com.one 10101\ncom.two 10102\n")
	for _, src := range selfAttribProcNetSources {
		selfFixtureWrite(t, filepath.Base(src.path), "header\n")
	}
	a := NewSelfAttribAggregator("")
	a.SetEnabled(true, "")
	return a, dir
}

func selfFixtureWrite(t *testing.T, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(packagesListPath), name), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func selfSocketRow(local, remote string, uid, inode int) string {
	return fmt.Sprintf("0: %s %s 01 00000000:00000000 00:00000000 00000000 %d 0 %d\n", local, remote, uid, inode)
}

func TestSelfIdentityConflictsAndExpiry(t *testing.T) {
	a, _ := selfSocketFixture(t)
	first := selfSocketRow("0100007F:C350", "04030201:01BB", 10101, 1001)
	second := selfSocketRow("0100007F:C351", "04030201:01BB", 10102, 1002)
	for _, rows := range []string{first + second, second + first, first + second + first} {
		selfFixtureWrite(t, "tcp", "header\n"+rows)
		if err := a.sampleOnce(); err != nil {
			t.Fatal(err)
		}
		if u, _, ok := a.LookupUID("1.2.3.4", 443); ok {
			t.Errorf("共享服务端不应绑定 UID %d", u)
		}
	}
	selfFixtureWrite(t, "tcp", "header\n"+first)
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if u, p, ok := a.LookupUID("::ffff:1.2.3.4", 443); !ok || u != 10101 || p != "com.one" {
		t.Fatalf("单一有效 UID 未恢复: %d %q", u, p)
	}
	a.lastTick = time.Now().Add(-time.Minute).Unix()
	if _, _, ok := a.LookupUID("1.2.3.4", 443); ok {
		t.Error("过期连接仍用于归属")
	}
}

func TestSelfIdentitySourceLoss(t *testing.T) {
	a, _ := selfSocketFixture(t)
	selfFixtureWrite(t, "tcp", "header\n"+selfSocketRow("0100007F:C350", "04030201:01BB", 10101, 1001))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Second).Unix()
	a.lastTick = old
	for _, src := range selfAttribProcNetSources {
		if err := os.Remove(src.path); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.sampleOnce(); err == nil {
		t.Error("全部连接表不可读被误作零流量")
	}
	if a.lastTick != old {
		t.Error("未读取任何数据却更新成功时间")
	}
	if _, _, ok := a.LookupUID("1.2.3.4", 443); ok {
		t.Error("不可见时仍沿用旧归属")
	}
}

func TestSelfIdentityPackageReplacement(t *testing.T) {
	a, _ := selfSocketFixture(t)
	if got := a.getPkgCache()[10101]; got != "com.one" {
		t.Fatal(got)
	}
	selfFixtureWrite(t, "replacement", "com.other 10101\ncom.x 10102\ncom.y 10102\n")
	if err := os.Rename(filepath.Join(filepath.Dir(packagesListPath), "replacement"), packagesListPath); err != nil {
		t.Fatal(err)
	}
	got := a.getPkgCache()
	if got[10101] != "com.other" || got[10102] != "" {
		t.Fatalf("共享 UID 或包替换仍被当成原应用: %v", got)
	}
}

func TestSelfIdentityPMBackoff(t *testing.T) {
	a, dir := selfSocketFixture(t)
	if err := os.Remove(packagesListPath); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pm")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho attempt >> \"$PM_ATTEMPTS\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	attempts := filepath.Join(dir, "attempts")
	t.Setenv("PM_ATTEMPTS", attempts)
	for i := 0; i < 4; i++ {
		a.getPkgCache()
	}
	if b, err := os.ReadFile(attempts); err != nil || strings.Count(string(b), "attempt") != 1 {
		t.Fatalf("失败后重复拉起 pm: %q, %v", b, err)
	}
	selfFixtureWrite(t, "packages.list", "com.recovered 10101\n")
	if a.getPkgCache()[10101] != "com.recovered" {
		t.Fatal("本机包表恢复后仍退避")
	}
}

func TestSelfIdentityPMCancel(t *testing.T) {
	a, dir := selfSocketFixture(t)
	if err := os.Remove(packagesListPath); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pm")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho wait > \"$PM_WAITING\"\n/bin/sleep 2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	signal := filepath.Join(dir, "waiting")
	t.Setenv("PM_WAITING", signal)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.RunSampler(ctx, func() bool { return true }) }()
	defer func() { cancel(); <-done }()
	returned := make(chan struct{})
	go func() { defer close(returned); a.SampleNow() }()
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(signal); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-returned
			t.Fatal("未启动隔离测试 pm")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	cancel()
	<-returned
	<-done
	elapsed := time.Since(start)
	t.Logf("取消耗时 %v", elapsed)
	if elapsed > time.Second {
		t.Errorf("子进程阻塞停机: %v", elapsed)
	}
	if a.lastTick != 0 {
		t.Fatal("取消后仍发布旧采样结果")
	}
}

func TestSelfIdentityVerifiedSamples(t *testing.T) {
	a, _ := selfSocketFixture(t)
	seen := map[string]string{}
	a.SetLabelSink(func(in LabelSampleInput) { seen[in.SNI] = in.Pkg })
	add := func(sip string, sport uint16, dip, sni string, quic bool) {
		a.QueueSelfTLS(sip, sport, LabelSampleInput{Time: time.Now(), RIP: dip, DPort: 443, SNI: sni, UID: 99999, Pkg: "untrusted", QUIC: quic})
	}
	add("127.0.0.1", 50000, "1.2.3.4", "one.test", false)
	add("127.0.0.1", 50001, "1.2.3.4", "two.test", false)
	add("::ffff:127.0.0.1", 50000, "::ffff:1.2.3.4", "udp.test", true)
	add("2001:db8::1", 50002, "2001:db8::2", "v6.test", false)
	add("127.0.0.1", 50003, "1.2.3.4", "gone.test", false)
	add("127.0.0.1", 50004, "1.2.3.4", "ambiguous.test", false)
	add("127.0.0.1", 50005, "1.2.3.4", "orphan.test", false)
	if len(seen) != 0 {
		t.Fatal("未确认所有者即写入样本")
	}
	selfFixtureWrite(t, "tcp", "header\n"+
		selfSocketRow("0100007F:C350", "04030201:01BB", 10101, 1)+
		selfSocketRow("0100007F:C351", "04030201:01BB", 10102, 2)+
		selfSocketRow("0100007F:C354", "04030201:01BB", 10101, 3)+
		selfSocketRow("0100007F:C354", "04030201:01BB", 10102, 4)+
		selfSocketRow("0100007F:C355", "04030201:01BB", 10101, 0))
	selfFixtureWrite(t, "tcp6", "header\n"+selfSocketRow("B80D0120000000000000000001000000:C352", "B80D0120000000000000000002000000:01BB", 10101, 5))
	selfFixtureWrite(t, "udp", "header\n"+selfSocketRow("0100007F:C350", "04030201:01BB", 10102, 6))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 || seen["one.test"] != "com.one" || seen["two.test"] != "com.two" || seen["udp.test"] != "com.two" || seen["v6.test"] != "com.one" {
		t.Fatalf("五元组归属异常: %v", seen)
	}
	if len(a.pendingTLS) != 0 {
		t.Fatal("已过一轮仍保留短连接")
	}
	if _, _, ok := a.LookupFlowUID("127.0.0.1", 50003, "1.2.3.4", 443, false); ok {
		t.Fatal("未匹配源端口却回退到服务端")
	}
	// 同一套接字五元组被另一个 UID 复用，不能将前一个应用的握手交给新所有者。
	add("127.0.0.1", 50000, "1.2.3.4", "reused.test", false)
	selfFixtureWrite(t, "tcp", "header\n"+selfSocketRow("0100007F:C350", "04030201:01BB", 10102, 7))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 4 {
		t.Fatalf("复用错误: %v", seen)
	}
}

func TestSelfIdentityQueueLifetimeAndAvailability(t *testing.T) {
	a, _ := selfSocketFixture(t)
	received := 0
	a.SetLabelSink(func(LabelSampleInput) { received++ })
	queue := func(i int) {
		a.QueueSelfTLS("127.0.0.1", uint16(i+1), LabelSampleInput{RIP: "1.2.3.4", DPort: 443, SNI: "example.test", Time: time.Now()})
	}
	for i := 0; i < 2048; i++ {
		queue(i)
	}
	if len(a.pendingTLS) != maxPendingSelfTLS {
		t.Fatalf("无界缓存: %d", len(a.pendingTLS))
	}
	a.SetEnabled(false, "off")
	queue(0)
	if len(a.pendingTLS) != 0 || a.Snapshot().AttributionStatus != "disabled" {
		t.Fatal("停采未清空")
	}
	a.SetEnabled(true, "")
	if a.Snapshot().AttributionStatus != "waiting" {
		t.Fatal("待采集误报正常")
	}
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if st := a.Snapshot(); st.AttributionStatus != "active" || st.AttributionSources != 3 {
		t.Fatalf("真实无流量误报失效: %+v", st)
	}
	if err := os.Remove(selfAttribProcNetSources[1].path); err != nil {
		t.Fatal(err)
	}
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if st := a.Snapshot(); st.AttributionStatus != "partial" || st.AttributionSources != 2 {
		t.Fatalf("缺少连接表未降级: %+v", st)
	}
	a.lastTick = time.Now().Add(-time.Minute).Unix()
	if a.Snapshot().AttributionStatus != "stale" {
		t.Error("过期连接表未降级")
	}
	queue(0)
	for key, sm := range a.pendingTLS {
		sm.Time = sm.Time.Add(-2 * selfOwnerMaxAge)
		a.pendingTLS[key] = sm
	}
	selfFixtureWrite(t, "tcp", "header\n"+selfSocketRow("0100007F:0001", "04030201:01BB", 10101, 8))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if len(a.pendingTLS) != 0 || received != 0 {
		t.Fatal("陈旧待验证记录误作新数据")
	}
}

func TestSelfIdentityRejectsECHOuterAndPartial(t *testing.T) {
	a, _ := selfSocketFixture(t)
	a.SetLabelSink(func(LabelSampleInput) { t.Error("不完整样本不应写入") })
	for _, s := range []LabelSampleInput{
		{RIP: "1.2.3.4", DPort: 443, SNI: "cloudflare-ech.com"},
		{RIP: "1.2.3.4", DPort: 443, SNI: "test.example", Partial: true},
		{RIP: "1.2.3.4", DPort: 443, SNI: "test.example", Time: time.Now().Add(-time.Minute)},
	} {
		a.QueueSelfTLS("127.0.0.1", 50000, s)
	}
	if len(a.pendingTLS) != 0 {
		t.Fatalf("弱证据被缓存: %d", len(a.pendingTLS))
	}
}

func TestSelfIdentityVPNCancel(t *testing.T) {
	a, dir := selfSocketFixture(t)
	old := runDumpsysVPNFn
	runDumpsysVPNFn = nil
	t.Cleanup(func() { runDumpsysVPNFn = old })
	resetDynamicVPNConduitCacheForTest()
	tun := filepath.Join(sysClassNetDir, "tun0")
	if err := os.MkdirAll(tun, 0700); err != nil {
		t.Fatal(err)
	}
	for n, v := range map[string]string{"tun_flags": "0x1001", "ifindex": "19"} {
		if err := os.WriteFile(filepath.Join(tun, n), []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	signal := filepath.Join(dir, "waiting")
	t.Setenv("VPN_WAITING", signal)
	if err := os.WriteFile(filepath.Join(dir, "dumpsys"), []byte("#!/bin/sh\necho wait > \"$VPN_WAITING\"\n/bin/sleep 3\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.RunSampler(ctx, func() bool { return true }) }()
	defer func() { cancel(); <-done }()
	a.SampleNow()
	deadline := time.Now().Add(time.Second)
	for {
		if _, err := os.Stat(signal); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("未启动隔离测试 dumpsys")
		}
		time.Sleep(time.Millisecond)
	}
	start := time.Now()
	a.SetEnabled(false, "disabled")
	cancel()
	<-done
	elapsed := time.Since(start)
	t.Logf("取消耗时 %v", elapsed)
	if elapsed > time.Second || a.lastTick != 0 || a.Snapshot().AttributionStatus != "disabled" {
		t.Fatal("停采未取消 VPN 子进程或发布了迟到结果")
	}
}

func TestSelfIdentityPrivateLogAndBound(t *testing.T) {
	a, dir := selfSocketFixture(t)
	a.jsonlDir = dir
	now := time.Now()
	p := filepath.Join(dir, "self_attrib."+now.Format("20060102")+".jsonl")
	target := filepath.Join(dir, "outside")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	rows := []SelfAttribConnRow{{UID: 10101, Remote: "127.0.0.1:443"}}
	if a.appendSelfObservation(now, rows) {
		t.Fatal("写入了符号链接目标")
	}
	if st, err := os.Stat(target); err != nil || st.Size() != 0 {
		t.Fatal("外部文件已更改")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if !a.appendSelfObservation(now, rows) {
		t.Fatal("日志写入未恢复")
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm()&0007 != 0 {
		t.Fatal("连接日志可供其他用户读取")
	}
	for i := 0; i < a.maxSeenTuples*3; i++ {
		a.seenTuples[fmt.Sprint(i)] = int64(i)
	}
	a.purgeSeenTuplesIfFullLocked()
	if len(a.seenTuples) > a.maxSeenTuples {
		t.Errorf("突发后连接去重表超限: %d", len(a.seenTuples))
	}
}

func TestSelfIdentityConcurrentSessionChanges(t *testing.T) {
	a, _ := selfSocketFixture(t)
	a.SetLabelSink(func(LabelSampleInput) {})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			a.QueueSelfTLS("127.0.0.1", uint16(i+1), LabelSampleInput{RIP: "1.2.3.4", DPort: 443, SNI: "example.test", Time: time.Now()})
			a.LookupFlowUID("127.0.0.1", uint16(i+1), "1.2.3.4", 443, false)
		}
	}()
	for i := 0; i < 25; i++ {
		if err := a.sampleOnce(); err != nil {
			t.Fatal(err)
		}
		a.SetEnabled(false, "off")
		a.SetLabelSink(nil)
		a.SetEnabled(true, "")
		a.SetLabelSink(func(LabelSampleInput) {})
	}
	<-done
	a.SetEnabled(false, "off")
	if len(a.pendingTLS) != 0 || len(a.ownersByFlow) != 0 {
		t.Fatal("停采仍保留运行态数据")
	}
}

func TestSelfIdentityPMProfiles(t *testing.T) {
	a, dir := selfSocketFixture(t)
	if err := os.Remove(packagesListPath); err != nil {
		t.Fatal(err)
	}
	pm := `#!/bin/sh
case "$*" in
"list packages -U")
  echo 'package:org.one uid:10101,1010101,1010101'
  echo 'package:org.two uid:10101'
  echo 'package:org.three uid:10102,bad,-1,1010102'
  echo 'package:org.four uid:10103'
  ;;
"list packages -s") echo 'package:android' ;;
*) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "pm"), []byte(pm), 0700); err != nil {
		t.Fatal(err)
	}
	checkSelfProfiles(t, a, map[int]string{10101: "", 1010101: "org.one", 1020101: "org.one", 10102: "org.three", 1010102: "org.three", 10103: "org.four", 1010103: ""})
}

func TestSelfIdentityExplicitProfile(t *testing.T) {
	a, _ := selfSocketFixture(t)
	selfFixtureWrite(t, "packages.list", "org.home 10101\norg.work 1010102\n")
	checkSelfProfiles(t, a, map[int]string{10101: "org.home", 1010101: "", 1020101: "", 1010102: "org.work", 1020102: "org.work", 1110101: "org.home"})
}

func checkSelfProfiles(t *testing.T, a *SelfAttribAggregator, want map[int]string) {
	t.Helper()
	labels := make(map[int]string)
	a.SetLabelSink(func(in LabelSampleInput) { labels[in.UID] = in.Pkg })
	body := "header\n"
	port := uint16(50000)
	for uid := range want {
		body += selfSocketRow(fmt.Sprintf("0100007F:%04X", port), "017100CB:01BB", uid, int(port))
		a.QueueSelfTLS("127.0.0.1", port, LabelSampleInput{RIP: "203.0.113.1", DPort: 443, SNI: "test.example"})
		port++
	}
	selfFixtureWrite(t, "tcp", body)
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	state := a.Snapshot()
	for uid, pkg := range want {
		app := state.AppsByUID[fmt.Sprint(uid)]
		got, sent := labels[uid]
		if app == nil || app.Pkg != pkg || got != pkg || sent != (pkg != "") {
			t.Errorf("uid=%d want %q, app=%+v label=%q sent=%t", uid, pkg, app, got, sent)
		}
	}
}

func TestSelfIdentitySharedMembership(t *testing.T) {
	for _, tc := range []struct {
		name, next, pkg string
		sampler         bool
	}{
		{"remaining", "com.one 10101\n", "com.one", true},
		{"gap", "com.one 10101\n", "com.one", true},
		{"reuse", "com.other 10101\n", "com.other", true},
		{"shared", "com.one 10101\ncom.other 10101\n", "", true},
		{"no_sampler", "com.one 10101\n", "com.one", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, dir := selfSocketFixture(t)
			const uid = 10101
			one := selfSocketRow("0100007F:C350", "017100CB:01BB", uid, 1)
			two := selfSocketRow("0100007F:C351", "017100CB:01BB", uid, 2)
			sample := func(packages, sockets string) *SelfApp {
				t.Helper()
				selfFixtureWrite(t, "next", packages+"com.control 10102\n")
				if err := os.Rename(filepath.Join(dir, "next"), packagesListPath); err != nil {
					t.Fatal(err)
				}
				selfFixtureWrite(t, "tcp", "header\n"+sockets)
				if err := a.sampleOnce(); err != nil {
					t.Fatal(err)
				}
				return a.Snapshot().AppsByUID["10101"]
			}
			a.SetLabelSink(func(in LabelSampleInput) { t.Errorf("旧共享连接被重标为 %q", in.Pkg) })
			sample("com.one 10101\ncom.two 10101\n", one+two)
			if tc.sampler {
				a.RecordBytes(map[int]ByteSample{uid: {RxBytes: 8192, TxBytes: 256}}, "ebpf", 100)
			}
			a.RecordSNI(uid, "old.test", 100)
			before := sample("com.two 10101\ncom.one 10101\ncom.one 10101\n", one)
			if before == nil || before.Pkg != "" || before.TotalConns != 2 || len(before.TopSNIs) != 1 || tc.sampler && before.RxBytes != 8192 {
				t.Fatalf("换序或重复行影响已确认的共享计数 %+v", before)
			}
			a.QueueSelfTLS("127.0.0.1", 50000, LabelSampleInput{RIP: "203.0.113.1", DPort: 443, SNI: "old.test"})
			if tc.name == "gap" {
				a.RecordBytes(nil, "ebpf", 101)
				a.RecordBytes(nil, "ebpf", 102)
				if got := a.Snapshot().AppsByUID["10101"]; got.ByteSamplerUpdatedAt != 0 || got.RxBytes != 0 {
					t.Fatalf("缺帧后仍显示旧值 %+v", got)
				}
			}
			after := sample(tc.next, one)
			if after == nil || after.Pkg != tc.pkg || after.TotalConns != 1 || after.ActiveConns != 1 || after.RxBytes != 0 || after.TxBytes != 0 || after.ByteSamplerUpdatedAt != 0 || len(after.TopSNIs) != 0 {
				t.Fatalf("新成员继承旧统计 %+v", after)
			}
			if !tc.sampler {
				return
			}
			raw := ByteSample{RxBytes: 8224, TxBytes: 258}
			if tc.name == "reuse" {
				raw = ByteSample{RxBytes: 32, TxBytes: 2}
			}
			a.RecordBytes(map[int]ByteSample{uid: raw}, "ebpf", 105)
			first := a.Snapshot().AppsByUID["10101"]
			if first.RxBytes != 32 || first.TxBytes != 2 || first.RxBytesDelta != 0 || first.TxBytesDelta != 0 {
				t.Fatalf("包变更后的首帧 %+v", first)
			}
			raw.RxBytes += 8
			a.RecordBytes(map[int]ByteSample{uid: raw}, "ebpf", 110)
			next := a.Snapshot().AppsByUID["10101"]
			if next.RxBytes != 40 || next.RxBytesDelta != 8 {
				t.Fatalf("后续差分错误 %+v", next)
			}
		})
	}
}

func TestSelfIdentityPendingOwnerChange(t *testing.T) {
	a, dir := selfSocketFixture(t)
	selfFixtureWrite(t, "packages.list", "com.one 10101\ncom.two 10101\ncom.control 10102\n")
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	var got []string
	a.SetLabelSink(func(in LabelSampleInput) { got = append(got, in.Pkg) })
	queue := func(port uint16) {
		a.QueueSelfTLS("127.0.0.1", port, LabelSampleInput{RIP: "203.0.113.1", DPort: 443, SNI: "demo.test"})
	}
	queue(50000)
	queue(50001)
	selfFixtureWrite(t, "next", "com.one 10101\ncom.control 10102\n")
	if err := os.Rename(filepath.Join(dir, "next"), packagesListPath); err != nil {
		t.Fatal(err)
	}
	selfFixtureWrite(t, "tcp", "header\n"+selfSocketRow("0100007F:C350", "017100CB:01BB", 10101, 1)+
		selfSocketRow("0100007F:C351", "017100CB:01BB", 10102, 2))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "com.control" {
		t.Errorf("换包前待确认的共享连接不应发给单包，收到 %v", got)
	}
	got = nil
	queue(50000)
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "com.one" {
		t.Errorf("换包后新连接没有正常归属，收到 %v", got)
	}
}

func TestSelfIdentityLateSampler(t *testing.T) {
	a, dir := selfSocketFixture(t)
	selfFixtureWrite(t, "packages.list", "com.one 10101\ncom.two 10101\ncom.control 10102\n")
	selfFixtureWrite(t, "tcp", "header\n"+selfSocketRow("0100007F:C350", "017100CB:01BB", 10101, 1)+
		selfSocketRow("0100007F:C351", "017100CB:01BB", 10102, 2))
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	selfFixtureWrite(t, "next", "com.one 10101\ncom.control 10102\n")
	if err := os.Rename(filepath.Join(dir, "next"), packagesListPath); err != nil {
		t.Fatal(err)
	}
	if err := a.sampleOnce(); err != nil {
		t.Fatal(err)
	}
	a.RecordBytes(map[int]ByteSample{10101: {RxBytes: 8192}, 10102: {RxBytes: 256}}, "ebpf", 101)
	apps := a.Snapshot().AppsByUID
	if apps["10101"].RxBytes != 0 || apps["10102"].RxBytes != 256 {
		t.Errorf("换包后首次读到开机累计，换包 UID %d，未变 UID %d", apps["10101"].RxBytes, apps["10102"].RxBytes)
	}
	a.RecordBytes(map[int]ByteSample{10101: {RxBytes: 8224}}, "ebpf", 102)
	if r := a.Snapshot().AppsByUID["10101"]; r.RxBytes != 32 || r.RxBytesDelta != 32 {
		t.Errorf("次帧收到 %d，增量 %d，期望均为 32", r.RxBytes, r.RxBytesDelta)
	}
}
