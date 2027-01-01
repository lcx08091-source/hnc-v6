// dataplane_verify_test.go — v5.40.0 数据面命中自检与 Go 1.27 goroutineleak 单元测试
//
// 覆盖范围:
//   1. parseTCStatsText: 标准 iproute2 / Android 变体格式、多类并发、requeues 逗号兼容
//   2. 原生 RTNetlink 报文解析器 parseNLTClassBatch (零 unsafe 验证 TCA_STATS2 BASIC/QUEUE)
//   3. 四类根因诊断状态机: hit / idle / bypass_offload / missing_class & missing_rule + shell_compat 回退
//   4. 内存上一帧快照差分(delta_bytes / delta_drops / observed_kbps)与计数器回绕保护
//   5. 32 位正交掩码 0xffff0000 低 16 位 netd netId 保护校验 checkNetdLow16Protection
//   6. Go 1.27 runtime/pprof goroutineleak 按需零闲置开销采样、debug=2 (leaked) 精确过滤与 selfcheck 集成
//   7. GET /api/dataplane_verify HTTP 端点契约与方法白名单校验

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc_httpd/internal/tcstats"
)

func TestBridgeParseTCClassDumpMsgsAndLegacyStatsFallback(t *testing.T) {
	// 1. 验证 TCA_STATS2 报文经 parseTCClassDumpMsgs + dpConvertHTBClassStatsMap 桥接无损转换 (含 mid=59 -> 1:59 = 0x00010059)
	var stream []byte
	stream = append(stream, testRTNLEncodeClassMsg(1, synthTCClassSpec{
		ifIndex:    17,
		handle:     0x00010059, // mid=59 -> iproute2 十六进制字面量 1:59 (绝非 1:3b!)
		parent:     0x00010001,
		kind:       "htb",
		rate32:     1_250_000,
		ceil32:     1_250_000,
		sentBytes:  10_485_760,
		sentPkts:   8192,
		drops:      25,
		requeues:   3,
		overlimits: 88,
		nestedFlag: true,
	})...)

	// 2. 验证老内核仅返回顶层 TCA_STATS (20B struct tc_stats) 时的回退解析
	var legacyStats [24]byte
	binary.LittleEndian.PutUint64(legacyStats[0:8], 4_194_304)
	binary.LittleEndian.PutUint32(legacyStats[8:12], 3200)
	binary.LittleEndian.PutUint32(legacyStats[12:16], 11) // drops
	binary.LittleEndian.PutUint32(legacyStats[16:20], 42) // overlimits
	var legacyAttrs []byte
	legacyAttrs = rtnlPutAttrString(legacyAttrs, rtnlTcaKind, "htb")
	legacyAttrs = rtnlPutAttr(legacyAttrs, rtnlTcaStats, legacyStats[:])
	stream = append(stream, rtnlBuildTCMsg(rtnlNewTClass, rtnlFMulti, 1, 17, 0x00010100, 0x00010001, 0, legacyAttrs)...)
	stream = append(stream, testRTNLEncodeDone(1)...)

	rawMap, err := parseTCClassDumpMsgs(stream, 17)
	if err != nil {
		t.Fatalf("parseTCClassDumpMsgs failed: %v", err)
	}
	out := dpConvertHTBClassStatsMap(rawMap)

	st59, ok := out["1:59"]
	if !ok {
		t.Fatalf("missing bridged class 1:59 in %+v", out)
	}
	if st59.SentBytes != 10_485_760 || st59.SentPkts != 8192 || st59.Drops != 25 || st59.Overlimits != 88 || st59.Requeues != 3 {
		t.Fatalf("unexpected 1:59 bridged stats: %+v", st59)
	}
	if gotMark59 := dpMarkForDevice(59, "1:59", nil); gotMark59 != uint32(0x00bb0000) {
		t.Fatalf("dpMarkForDevice(59) = 0x%08x, want 0x00bb0000", gotMark59)
	}

	st100, ok := out["1:100"]
	if !ok || st100.SentBytes != 4_194_304 || st100.SentPkts != 3200 || st100.Drops != 11 || st100.Overlimits != 42 {
		t.Fatalf("legacy TCA_STATS fallback mismatch for 1:100: ok=%v st=%+v", ok, st100)
	}
}

func TestDataplaneVerifyFourVerdictsAndDelta(t *testing.T) {
	tmp := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("run/hnc_state", "ACTIVE:wlan2\n")
	mustWrite("run/offload_guard.json", `{
		"mode": "on",
		"offload_state": "IDLE",
		"fallback_active": true,
		"slowpath": true,
		"tether_offload_disabled": true,
		"hwnat": "disabled"
	}`)
	mustWrite("data/device_names.json", `{
		"aa:bb:cc:dd:ee:01": "客厅平板-命中",
		"aa:bb:cc:dd:ee:02": "卧室手机-空闲",
		"aa:bb:cc:dd:ee:03": "游戏主机-旁路",
		"aa:bb:cc:dd:ee:04": "电视盒子-缺队列",
		"aa:bb:cc:dd:ee:05": "书房电脑-缺过滤器"
	}`)
	mustWrite("data/rules.json", `{
		"clsact_bpf_mode": "on",
		"quic_block": true,
		"devices": {
			"aa:bb:cc:dd:ee:01": {"mark_id": 1, "down_mbps": 20, "up_mbps": 10, "limit_enabled": true, "app_qos": true},
			"aa:bb:cc:dd:ee:02": {"mark_id": 2, "down_mbps": 15, "up_mbps": 5, "limit_enabled": true},
			"aa:bb:cc:dd:ee:03": {"mark_id": 3, "down_mbps": 10, "up_mbps": 5, "limit_enabled": true},
			"aa:bb:cc:dd:ee:04": {"mark_id": 4, "down_mbps": 8,  "up_mbps": 4, "limit_enabled": true},
			"aa:bb:cc:dd:ee:05": {"mark_id": 5, "down_mbps": 12, "up_mbps": 6, "limit_enabled": true}
		}
	}`)
	mustWrite("data/app_limits.json", `{
		"version": 1,
		"items": [
			{"mac": "aa:bb:cc:dd:ee:01", "app_id": "douyin", "down_mbps": 4.0}
		]
	}`)
	mustWrite("data/devices.json", `{
		"aa:bb:cc:dd:ee:01": {"ip": "192.168.43.101", "online": true, "rx_bytes": 5000000, "tx_bytes": 1000000},
		"aa:bb:cc:dd:ee:02": {"ip": "192.168.43.102", "online": true, "rx_bytes": 0, "tx_bytes": 0},
		"aa:bb:cc:dd:ee:03": {"ip": "192.168.43.103", "online": true, "rx_bytes": 9000000, "tx_bytes": 2000000},
		"aa:bb:cc:dd:ee:04": {"ip": "192.168.43.104", "online": true, "rx_bytes": 10000, "tx_bytes": 2000},
		"aa:bb:cc:dd:ee:05": {"ip": "192.168.43.105", "online": true, "rx_bytes": 0, "tx_bytes": 0}
	}`)

	tetherLimitPin := filepath.Join(tmp, "bpf_tether_limit")
	macPin := filepath.Join(tmp, "bpf_mac_map")
	ipPin := filepath.Join(tmp, "bpf_ip_map")
	mustWrite("bpf_tether_limit", "20: 0\n21: 0\n")
	mustWrite("bpf_mac_map", "01: 0x00810000\n02: 0x00820000\n03: 0x00830000\n")
	mustWrite("bpf_ip_map", "192.168.43.101: 0x00810000\n192.168.43.102: 0x00820000\n")

	curNow := time.Unix(1763520000, 0)
	downFrame := map[string]TCClassStats{
		"1:1":    {ClassID: "1:1", ParentID: "root", SentBytes: 8000000},
		"1:100":  {ClassID: "1:100", ParentID: "1:1", SentBytes: 2097152, SentPkts: 1600, Drops: 10, Overlimits: 45},
		"1:9001": {ClassID: "1:9001", ParentID: "1:100", SentBytes: 524288, SentPkts: 400, Drops: 3, Overlimits: 12},
		"1:2":    {ClassID: "1:2", ParentID: "1:1", SentBytes: 0, SentPkts: 0, Drops: 0, Overlimits: 0},
		"1:3":    {ClassID: "1:3", ParentID: "1:1", SentBytes: 0, SentPkts: 0, Drops: 0, Overlimits: 0},
		// 1:4 故意缺失 -> 触发 missing_class
		// 1:5 类存在但缺少 fw/u32 过滤器 -> 触发 missing_rule
		"1:5": {ClassID: "1:5", ParentID: "1:1", SentBytes: 0},
	}
	upFrame := map[string]TCClassStats{
		"1:1":   {ClassID: "1:1", ParentID: "root", SentBytes: 3000000},
		"1:100": {ClassID: "1:100", ParentID: "1:1", SentBytes: 512000, SentPkts: 500, Drops: 2, Overlimits: 8},
		"1:2":   {ClassID: "1:2", ParentID: "1:1", SentBytes: 0},
		"1:3":   {ClassID: "1:3", ParentID: "1:1", SentBytes: 0},
		"1:5":   {ClassID: "1:5", ParentID: "1:1", SentBytes: 0},
	}

	// 核验限速必须有速率上限，核验三档优先级必须有对应子类。
	for id, rate := range map[string]uint64{"1:100": 20000, "1:2": 15000, "1:3": 10000, "1:5": 12000, "1:9001": 4000} {
		q := downFrame[id]
		q.CeilKbps = rate
		downFrame[id] = q
	}
	for id, rate := range map[string]uint64{"1:100": 10000, "1:2": 5000, "1:3": 5000, "1:5": 6000} {
		q := upFrame[id]
		q.CeilKbps = rate
		upFrame[id] = q
	}
	for _, id := range []string{"1:a005", "1:a006", "1:a007"} {
		downFrame[id] = TCClassStats{ClassID: id, ParentID: "1:100", CeilKbps: 20000}
	}
	snaps := newDPVerifySnapshotStore()
	env := &dpVerifyEnv{
		HNCDir:            tmp,
		UplinkIface:       "ifb0",
		BPFMACMapPin:      macPin,
		BPFIPMapPin:       ipPin,
		BPFTetherLimitPin: tetherLimitPin,
		Now:               func() time.Time { return curNow },
		ReadFile:          os.ReadFile,
		Exists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		Ifindex: func(ifc string) int {
			switch ifc {
			case "wlan2":
				return 11
			case "ifb0":
				return 12
			}
			return 0
		},
		DumpHTBNetlink: func(ifindex int) (map[string]TCClassStats, error) {
			if ifindex == 11 {
				cp := make(map[string]TCClassStats, len(downFrame))
				for k, v := range downFrame {
					cp[k] = v
				}
				return cp, nil
			}
			cp := make(map[string]TCClassStats, len(upFrame))
			for k, v := range upFrame {
				cp[k] = v
			}
			return cp, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
			joined := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "hnc_clsact_ctl check wlan2"):
				return clsactReportText(clsactTestReport("wlan2", 11)), nil
			case strings.Contains(joined, "tc filter show dev wlan2 ingress"):
				return "filter parent ffff: protocol all pref 1 bpf chain 0 handle 0x1 hnc_clsact direct-action\nfilter parent ffff: protocol all pref 2 matchall chain 0 action mirred (Egress Redirect to device ifb0)\n", nil
			case strings.Contains(joined, "tc filter show dev wlan2"):
				return "filter parent 1: protocol all pref 50 fw chain 0 handle 0x00810000/0x00ff0000 fw classid 1:100\n" +
					"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00820000/0x00ff0000 fw classid 1:2\n" +
					"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00830000/0x00ff0000 fw classid 1:3\n", nil
			case strings.Contains(joined, "tc filter show dev ifb0"):
				return "filter parent 1: protocol all pref 50 fw chain 0 handle 0x00810000/0x00ff0000 fw classid 1:100\n" +
					"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00820000/0x00ff0000 fw classid 1:2\n" +
					"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00830000/0x00ff0000 fw classid 1:3\n" +
					"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00850000/0x00ff0000 fw classid 1:5\n", nil
			case strings.Contains(joined, "iptables -w 2 -t mangle -S"):
				return "-A HNC_MARK -m mac --mac-source AA:BB:CC:DD:EE:01 -j CONNMARK --set-xmark 0x00810000/0x00ff0000\n" +
					"-A HNC_RESTORE -j CONNMARK --restore-mark --nfmask 0xffff0000 --ctmask 0xffff0000\n", nil
			case strings.Contains(joined, "ip6tables -w 2 -t mangle -S"):
				return "-A HNC_MARK -m mac --mac-source AA:BB:CC:DD:EE:01 -j CONNMARK --set-xmark 0x00810000/0x00ff0000\n", nil
			case strings.Contains(joined, "ip6tables -w 2 -t filter -S"):
				return "-N HNC_QUIC\n-A FORWARD -j HNC_QUIC\n-A HNC_QUIC -i wlan2 -p udp -m udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable\n", nil
			}
			return "", nil
		},
		Snaps: snaps,
	}

	dpUseSynchronousCounters(env)
	// 第一帧只建立基线，已有累计值不能证明本窗口有流量。
	rep1 := runDataplaneVerify(env, dpVerifyOptions{})
	if len(rep1.Devices) != 5 || rep1.Devices[0].ReasonCode != "baseline" || rep1.Devices[0].AppClasses[0].Verdict != "idle" {
		t.Fatalf("historical counters misreported: %+v", rep1.Devices)
	}
	if !rep1.OK || rep1.EngineMode != dpEngineNativeNetlink || !rep1.NetdLow16Protected || rep1.MarkLayout != dpMarkLayoutV540 {
		t.Fatalf("unexpected top-level report1: %+v", rep1)
	}
	if !rep1.BPFMaps.ClsactAttached || !rep1.BPFMaps.IFBRedirectPrio2 || !rep1.BPFMaps.TetherLimitZeroed || rep1.BPFMaps.MACMarkEntries != 3 || rep1.BPFMaps.IPMarkEntries != 2 {
		t.Fatalf("unexpected bpf_maps in report1: %+v", rep1.BPFMaps)
	}
	if !rep1.IPv6QUICControlled {
		t.Fatalf("expected ipv6_quic_controlled=true")
	}

	// 第 2 帧(+2 秒): 模拟 system_server 改写 tether_limit_map 为非 0(U64_MAX), 设备 1 HTB 增长 +250KB, 设备 3 有客户端流量但 HTB 仍为 0 -> bypass_offload!
	curNow = curNow.Add(2 * time.Second)
	mustWrite("bpf_tether_limit", "20: 18446744073709551615\n")
	app := downFrame["1:9001"]
	app.SentBytes += 25000
	downFrame["1:9001"] = app
	downFrame["1:100"] = TCClassStats{ClassID: "1:100", ParentID: "1:1", CeilKbps: 20000, SentBytes: 2097152 + 250000, SentPkts: 1800, Drops: 15, Overlimits: 60}
	mustWrite("data/devices.json", `{
		"aa:bb:cc:dd:ee:01": {"ip": "192.168.43.101", "online": true, "rx_bytes": 5300000, "tx_bytes": 1000000},
		"aa:bb:cc:dd:ee:02": {"ip": "192.168.43.102", "online": true, "rx_bytes": 0, "tx_bytes": 0},
		"aa:bb:cc:dd:ee:03": {"ip": "192.168.43.103", "online": true, "rx_bytes": 12000000, "tx_bytes": 2500000},
		"aa:bb:cc:dd:ee:04": {"ip": "192.168.43.104", "online": true, "rx_bytes": 10000, "tx_bytes": 2000},
		"aa:bb:cc:dd:ee:05": {"ip": "192.168.43.105", "online": true, "rx_bytes": 0, "tx_bytes": 0}
	}`)

	rep2 := runDataplaneVerify(env, dpVerifyOptions{})
	if rep2.BPFMaps.TetherLimitZeroed {
		t.Fatalf("expected TetherLimitZeroed=false when limit_map was overwritten to U64_MAX")
	}

	byMAC := make(map[string]DataplaneDeviceEntry)
	for _, d := range rep2.Devices {
		byMAC[d.MAC] = d
	}

	// 校验 1: hit + 增量速率计算 (250000 bytes * 8 / 2s / 1000 = 1000 kbps)
	d1 := byMAC["aa:bb:cc:dd:ee:01"]
	if d1.Verdict != "hit" || d1.DownDeltaBytes != 250000 || d1.DownDeltaDrops != 5 || d1.DownObservedKbps != 1000 {
		t.Fatalf("device 1 hit/delta mismatch: %+v", d1)
	}
	if len(d1.AppClasses) != 1 || d1.AppClasses[0].ClassID != "1:9001" || d1.AppClasses[0].Verdict != "hit" {
		t.Fatalf("device 1 app_classes mismatch: %+v", d1.AppClasses)
	}

	// 校验 2: idle
	if d2 := byMAC["aa:bb:cc:dd:ee:02"]; d2.Verdict != "idle" {
		t.Fatalf("expected device 2 verdict=idle, got %+v", d2)
	}

	// 校验 3: bypass + tether_bpf_bypass + 双路径修复指引
	if d3 := byMAC["aa:bb:cc:dd:ee:03"]; d3.Verdict != "bypass" || d3.ReasonCode != "tether_bpf_bypass" || d3.Advice != dpBypassDualPathAdvice {
		t.Fatalf("expected device 3 verdict=bypass reason_code=tether_bpf_bypass advice=dual-path, got %+v", d3)
	}

	// 校验 4: missing_class
	if d4 := byMAC["aa:bb:cc:dd:ee:04"]; d4.Verdict != "missing_class" {
		t.Fatalf("expected device 4 verdict=missing_class, got %+v", d4)
	}

	// 校验 5: missing_rule
	if d5 := byMAC["aa:bb:cc:dd:ee:05"]; d5.Verdict != "missing_rule" {
		t.Fatalf("expected device 5 verdict=missing_rule, got %+v", d5)
	}

	if rep2.Summary.ControlledDevices != 5 || rep2.Summary.HittingCount != 1 || rep2.Summary.IdleCount != 1 || rep2.Summary.BypassOrMissingCount != 3 || rep2.Summary.OverallStatus != "fail" {
		t.Fatalf("unexpected summary: %+v", rep2.Summary)
	}
	if rep2.GoroutineLeak != nil {
		t.Fatalf("expected goroutineleak=nil by default (zero idle overhead), got %+v", rep2.GoroutineLeak)
	}

	// 校验 6: 原生 Netlink 不可用时无缝回退 shell_compat (`tc -s class show dev wlan2`)
	env.DumpHTBNetlink = func(int) (map[string]TCClassStats, error) {
		return nil, errors.New("netlink disabled in test")
	}
	origRun := env.RunCmd
	env.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		joined := name + " " + strings.Join(args, " ")
		if strings.Contains(joined, "tc -s class show dev wlan2") {
			return "class htb 1:100 parent 1:1 rate 20Mbit ceil 20Mbit\n Sent 3000000 bytes 2100 pkt (dropped 20, overlimits 70 requeues 0)\n" +
				"class htb 1:9001 parent 1:100 rate 4Mbit ceil 4Mbit\n Sent 600000 bytes 450 pkt (dropped 4, overlimits 15 requeues 0)\n", nil
		}
		if strings.Contains(joined, "tc -s class show dev ifb0") {
			return "class htb 1:100 parent 1:1 rate 10Mbit ceil 10Mbit\n Sent 600000 bytes 550 pkt (dropped 3, overlimits 9 requeues 0)\n", nil
		}
		return origRun(ctx, name, args...)
	}
	curNow = curNow.Add(2 * time.Second)
	repFallback := runDataplaneVerify(env, dpVerifyOptions{})
	if repFallback.EngineMode != dpEngineShellCompat {
		t.Fatalf("expected engine_mode=%s on netlink fallback, got %s", dpEngineShellCompat, repFallback.EngineMode)
	}
}

func TestCheckNetdLow16Protection(t *testing.T) {
	layout, ok := checkNetdLow16Protection(
		"-A HNC_MARK -j CONNMARK --set-xmark 0x00820000/0x00ff0000\n-A HNC_RESTORE -j CONNMARK --restore-mark --nfmask 0xffff0000 --ctmask 0xffff0000\n",
		"-A HNC_APP_LIMIT_UP -j CONNMARK --set-xmark 0x01000000/0xff000000\n",
		"filter parent 1: protocol all pref 50 fw chain 0 handle 0x00820000/0x00ff0000 fw classid 1:2\n",
	)
	if !ok || layout != dpMarkLayoutV540 {
		t.Fatalf("expected v540 low16 protected, got layout=%s ok=%v", layout, ok)
	}

	layoutLegacy, okLegacy := checkNetdLow16Protection(
		"-A HNC_MARK -j MARK --set-xmark 0x800002/0xffffffff\n",
		"",
		"",
	)
	if okLegacy || layoutLegacy != dpMarkLayoutLegacy {
		t.Fatalf("expected legacy low16 overlap detection, got layout=%s ok=%v", layoutLegacy, okLegacy)
	}
}

func TestGoroutineLeakOnDemandSamplingAndHTTP(t *testing.T) {
	origDump := goroutineLeakDumpFn
	defer func() { goroutineLeakDumpFn = origDump }()

	calls := 0
	goroutineLeakDumpFn = func() (string, bool, error) {
		calls++
		// 模拟 Go 1.27 WriteTo(&buf, 2) 真实混合输出:
		// 包含普通运行中/IO 等待协程(不带 leaked 后缀)与 2 个永久阻塞泄漏协程(带 (leaked) 标记)
		return `goroutine 1 [running]:
runtime/pprof.writeGoroutineLeakStacks({0x1234, 0xc000100000})
	/usr/local/go/src/runtime/pprof/pprof.go:812 +0x94

goroutine 18 [IO wait]:
internal/poll.runtime_pollWait(0x7f001234, 0x72)
	/usr/local/go/src/runtime/netpoll.go:351 +0xa0

goroutine 25 [chan receive]:
main.(*server).RateLoop(0xc000200000, 0xc000180070)
	/data/local/hnc/daemon/hnc_httpd/server.go:698 +0x88

goroutine 41 [chan send (leaked)]:
main.leakyWorker.func1()
	/data/local/hnc/daemon/hnc_httpd/worker.go:54 +0x44
created by main.leakyWorker in goroutine 19
	/data/local/hnc/daemon/hnc_httpd/worker.go:52 +0x70

goroutine 42 [sync.Mutex.Lock (leaked), 5 minutes]:
sync.(*Mutex).Lock(...)
main.deadlockTask()
	/data/local/hnc/daemon/hnc_httpd/worker.go:89 +0x68
`, true, nil
	}

	// 1. 默认 run=false 必须完全零调用、零开销返回 nil
	if got := sampleGoroutineLeakProfile(false); got != nil || calls != 0 {
		t.Fatalf("sampleGoroutineLeakProfile(false) must be no-op: got=%+v calls=%d", got, calls)
	}

	// 2. 显式 run=true 必须仅识别 2 个带 (leaked) 头的协程, 绝不误报前 3 个正常协程
	sum := sampleGoroutineLeakProfile(true)
	if calls != 1 || sum == nil || !sum.Sampled || !sum.Supported {
		t.Fatalf("unexpected sample result: calls=%d sum=%+v", calls, sum)
	}
	if sum.LeakedCount != 2 || sum.Status != "leak_detected" || len(sum.PreviewStacks) != 2 {
		t.Fatalf("expected 2 leaked goroutines, got: %+v", sum)
	}
	if !strings.Contains(sum.PreviewStacks[0], "[chan send (leaked)]") || !strings.Contains(sum.PreviewStacks[1], "[sync.Mutex.Lock (leaked)") {
		t.Fatalf("unexpected preview stacks: %#v", sum.PreviewStacks)
	}

	// 3. 验证 selfcheck scGoroutineLeakItem 仅在 run/diag_goroutineleak.enabled 开关存在时触发
	tmp := t.TempDir()
	scC := &scCtx{
		env: &scEnv{
			HNCDir: tmp,
			Exists: func(p string) bool {
				_, err := os.Stat(p)
				return err == nil
			},
			Getenv: func(string) string { return "" },
		},
	}
	if _, ok := scGoroutineLeakItem(scC); ok || calls != 1 {
		t.Fatalf("scGoroutineLeakItem should skip when diag flag file is absent")
	}

	flagFile := filepath.Join(tmp, dpDiagLeakFlagRelPath)
	_ = os.MkdirAll(filepath.Dir(flagFile), 0o755)
	_ = os.WriteFile(flagFile, []byte("1\n"), 0o644)

	it, ok := scGoroutineLeakItem(scC)
	if !ok || it.ID != "proc_goroutineleak" || it.Status != scWarn || calls != 2 {
		t.Fatalf("expected proc_goroutineleak warn item when flag enabled, got ok=%v it=%+v calls=%d", ok, it, calls)
	}

	// 4. 验证 GET /api/dataplane_verify HTTP 处理与 POST 405 拦截
	_ = os.Remove(flagFile)
	srv := &server{hncDir: tmp}

	wPost := httptest.NewRecorder()
	rPost := httptest.NewRequest(http.MethodPost, "/api/dataplane_verify", nil)
	srv.apiDataplaneVerify(wPost, rPost)
	if wPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /api/dataplane_verify, got %d", wPost.Code)
	}

	wGetNoLeak := httptest.NewRecorder()
	rGetNoLeak := httptest.NewRequest(http.MethodGet, "/api/dataplane_verify", nil)
	srv.apiDataplaneVerify(wGetNoLeak, rGetNoLeak)
	if wGetNoLeak.Code != http.StatusOK || calls != 2 {
		t.Fatalf("GET /api/dataplane_verify without param should not sample goroutineleak: code=%d calls=%d", wGetNoLeak.Code, calls)
	}

	wGetLeak := httptest.NewRecorder()
	rGetLeak := httptest.NewRequest(http.MethodGet, "/api/dataplane_verify?goroutineleak=1", nil)
	srv.apiDataplaneVerify(wGetLeak, rGetLeak)
	if wGetLeak.Code != http.StatusOK || calls != 3 {
		t.Fatalf("GET /api/dataplane_verify?goroutineleak=1 should sample once: code=%d calls=%d", wGetLeak.Code, calls)
	}
	var httpRep DataplaneVerifyReport
	if err := json.Unmarshal(wGetLeak.Body.Bytes(), &httpRep); err != nil {
		t.Fatalf("unmarshal GET response failed: %v", err)
	}
	if httpRep.GoroutineLeak == nil || httpRep.GoroutineLeak.LeakedCount != 2 || httpRep.GoroutineLeak.Trigger != "query_param" {
		t.Fatalf("unexpected GET goroutineleak payload: %+v", httpRep.GoroutineLeak)
	}

	// 5. 验证 dispatchDataplaneVerifyAction check_goroutineleak="1" JSON 契约序列化
	resp, handled := dispatchDataplaneVerifyAction(srv, "dataplane_verify_run", map[string]string{"check_goroutineleak": "1"})
	if !handled || !resp.OK || calls != 4 {
		t.Fatalf("dispatchDataplaneVerifyAction failed: handled=%v resp=%+v calls=%d", handled, resp, calls)
	}
	var parsed DataplaneVerifyReport
	if err := json.Unmarshal([]byte(resp.Detail), &parsed); err != nil {
		t.Fatalf("invalid action detail JSON: %v", err)
	}
	if parsed.GoroutineLeak == nil || parsed.GoroutineLeak.LeakedCount != 2 || parsed.GoroutineLeak.Trigger != "action_param" {
		t.Fatalf("expected goroutineleak in action report, got %+v", parsed.GoroutineLeak)
	}
}

func TestGoroutineLeakRealStdlibCall(t *testing.T) {
	// 直接调用真实标准库 runtime/pprof.Lookup("goroutineleak"):
	// 在 Go 1.27+ 下应返回 Supported=true 且健康无泄漏(LeakedCount == 0);
	// 在低版本 Go 工具链下亦优雅返回 Supported=false 不崩溃。
	sum := sampleGoroutineLeakProfile(true)
	if sum == nil || !sum.Sampled {
		t.Fatalf("real sampleGoroutineLeakProfile(true) failed: %+v", sum)
	}
	if sum.Supported && sum.Status != "clean" && sum.Status != "leak_detected" {
		t.Fatalf("unexpected real stdlib status on Go 1.27+: %+v", sum)
	}
}

func TestBlacklistedDeviceVerdictPrecedenceOverNeedsHTB(t *testing.T) {
	// [R-4] 当设备同时配置了 HTB 限速/应用 QoS/单应用限速且处于黑名单时,
	// HNC_CTRL 在转发层直接阻断包(不会进入 HTB 队列), 必须优先按黑名单阻断规则裁决而非误报 missing_class!
	sp := dpControlledSpec{
		mac:          "aa:bb:cc:dd:ee:66",
		name:         "拉黑但保留旧限速配置的设备",
		ip:           "192.168.43.166",
		online:       true,
		blacklisted:  true,
		limitEnabled: true,
		markID:       6,
		downMbps:     20,
		upMbps:       10,
		appQoS:       true,
		appLimits: []dpIndexedAppLimit{
			{globalIdx: 0, item: AppLimitItem{MAC: "aa:bb:cc:dd:ee:66", AppID: "douyin", DownMbps: 4}},
		},
	}

	// 场景 1: 双栈 HNC_CTRL 已挂载该 MAC, 即使 downClassPresent=false / anyAppMissing=true 也必须判为 hit("黑名单阻断生效")
	// HNC-02: 旧夹具缺少 -N HNC_CTRL 与 -A FORWARD -j HNC_CTRL 挂接行, 按新解析器补齐(保留原测试意图)。
	v1, lbl1, _, _ := dpComputeDeviceVerdict(
		true, sp, "1:6", false, false,
		TCClassStats{}, TCClassStats{}, 0, 0,
		true, false, false,
		nil, nil, nil, false,
		"-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source aa:bb:cc:dd:ee:66 -j DROP\n",
		"-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source aa:bb:cc:dd:ee:66 -j DROP\n",
		DataplaneBPFMaps{}, DataplaneOffloadGuard{}, "IDLE",
	)
	if v1 != "hit" || lbl1 != "黑名单阻断生效" {
		t.Fatalf("expected hit/黑名单阻断生效 when blacklisted + needsHTB, got verdict=%q label=%q", v1, lbl1)
	}

	// 场景 2: IPv4 HNC_CTRL 缺失该 MAC -> 判为 missing_rule("阻断规则缺失")
	v2, lbl2, _, _ := dpComputeDeviceVerdict(
		true, sp, "1:6", true, true,
		TCClassStats{SentBytes: 1024}, TCClassStats{}, 0, 0,
		false, false, false,
		map[string]uint32{"1:6": 0x00860000}, nil, map[string]bool{"1:6": true}, false,
		"-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n",
		"",
		DataplaneBPFMaps{}, DataplaneOffloadGuard{}, "IDLE",
	)
	if v2 != "missing_rule" || lbl2 != "阻断规则缺失" {
		t.Fatalf("expected missing_rule/阻断规则缺失 when v4 HNC_CTRL misses MAC, got verdict=%q label=%q", v2, lbl2)
	}

	// 场景 3: IPv4 已挂载但 ip6tables HNC_CTRL 缺失该 MAC -> 判为 missing_rule("IPv6 阻断缺失")
	// HNC-02: v4 夹具同样补挂接行, 保留「v4 生效 / v6 缺失」的原意图。
	v3, lbl3, _, _ := dpComputeDeviceVerdict(
		true, sp, "1:6", false, false,
		TCClassStats{}, TCClassStats{}, 0, 0,
		false, false, false,
		nil, nil, nil, false,
		"-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n-A HNC_CTRL -m mac --mac-source AA:BB:CC:DD:EE:66 -j DROP\n",
		"-N HNC_CTRL\n-A FORWARD -j HNC_CTRL\n",
		DataplaneBPFMaps{}, DataplaneOffloadGuard{}, "IDLE",
	)
	if v3 != "missing_rule" || lbl3 != "IPv6 阻断缺失" {
		t.Fatalf("expected missing_rule/IPv6 阻断缺失 when v6 HNC_CTRL misses MAC, got verdict=%q label=%q", v3, lbl3)
	}
}

func TestCheckIPv6QUICControlledExactChainMatch(t *testing.T) {
	appLimOnly := "-N HNC_QUIC_APPLIM\n" +
		"-A FORWARD -j HNC_QUIC_APPLIM\n" +
		"-A HNC_QUIC_APPLIM -m mac --mac-source aa:bb:cc:dd:ee:01 -p udp -m udp --dport 443 -d 2400:3200::1/128 -j REJECT --reject-with icmp6-port-unreachable\n"

	// 1. 仅含单应用限速链 HNC_QUIC_APPLIM 且 quic_block=false 时, IPv6QUICControlled 必须为 false
	if dpCheckIPv6QUICControlled(false, appLimOnly, "wlan2") {
		t.Fatalf("dpCheckIPv6QUICControlled(false, HNC_QUIC_APPLIM) must be false")
	}
	if dpCheckIPv6QUICControlled(true, appLimOnly, "wlan2") {
		t.Fatalf("dpCheckIPv6QUICControlled(true, HNC_QUIC_APPLIM without HNC_QUIC) must be false")
	}

	// 2. 存在空的 HNC_QUIC 链定义但 443 规则仅在 HNC_QUIC_APPLIM 中时, 仍为 false
	if dpCheckIPv6QUICControlled(true, "-N HNC_QUIC\n-A FORWARD -j HNC_QUIC\n"+appLimOnly, "wlan2") {
		t.Fatalf("empty HNC_QUIC chain + HNC_QUIC_APPLIM 443 rule must be false")
	}

	// 3. 含真实全局 HNC_QUIC 443 阻断规则(无论是否并存 HNC_QUIC_APPLIM)时, 必须为 true
	globalQUIC := "-N HNC_QUIC\n" +
		"-A FORWARD -j HNC_QUIC\n" +
		"-A HNC_QUIC -i wlan2 -p udp -m udp --dport 443 -j REJECT --reject-with icmp6-port-unreachable\n"
	if dpCheckIPv6QUICControlled(false, globalQUIC, "wlan2") {
		t.Fatal("non-zero command with stdout claimed a verified rule")
	}
	if !dpCheckIPv6QUICControlled(true, globalQUIC, "wlan2") {
		t.Fatalf("expected true when global HNC_QUIC 443 rule is present")
	}
	if !dpCheckIPv6QUICControlled(true, appLimOnly+globalQUIC, "wlan2") {
		t.Fatalf("expected true when both HNC_QUIC_APPLIM and global HNC_QUIC 443 rules are present")
	}

	// 4. 完整 runDataplaneVerify 回归: quic_block=false + 仅存在 HNC_QUIC_APPLIM 时 rep.IPv6QUICControlled 为 false
	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, "run"), 0o755)
	_ = os.MkdirAll(filepath.Join(tmp, "data"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "run", "hnc_state"), []byte("ACTIVE:wlan2\n"), 0o644)
	_ = os.WriteFile(filepath.Join(tmp, "data", "rules.json"), []byte(`{"quic_block": false, "devices": {}}`), 0o644)

	env := &dpVerifyEnv{
		HNCDir:      tmp,
		UplinkIface: "ifb0",
		Now:         func() time.Time { return time.Unix(1763520100, 0) },
		ReadFile:    os.ReadFile,
		Exists:      func(p string) bool { _, err := os.Stat(p); return err == nil },
		Ifindex:     func(string) int { return 11 },
		DumpHTBNetlink: func(int) (map[string]TCClassStats, error) {
			return map[string]TCClassStats{"1:1": {ClassID: "1:1", ParentID: "root"}}, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
			joined := name + " " + strings.Join(args, " ")
			if strings.Contains(joined, "ip6tables -w 2 -t filter -S") {
				return appLimOnly, nil
			}
			return "", nil
		},
		Snaps: newDPVerifySnapshotStore(),
	}
	rep := runDataplaneVerify(env, dpVerifyOptions{})
	if rep.IPv6QUICControlled {
		t.Fatalf("runDataplaneVerify with quic_block=false and HNC_QUIC_APPLIM only: IPv6QUICControlled=true, want false")
	}
}

func TestDataplaneVerifyRC4RatioBypassAndUnavailableAndHonestBPFMaps(t *testing.T) {
	tmp := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("run/hnc_state", "ACTIVE:wlan2\n")
	mustWrite("run/offload_guard.json", `{"mode":"auto","offload_state":"IDLE","slowpath":true,"tether_offload_disabled":true}`)
	mustWrite("data/rules.json", `{
		"devices": {
			"aa:bb:cc:dd:ee:11": {"mark_id": 1, "down_mbps": 20, "up_mbps": 10, "limit_enabled": true}
		}
	}`)
	mustWrite("data/devices.json", `{
		"aa:bb:cc:dd:ee:11": {"ip": "192.168.43.111", "online": true, "rx_bytes": 100000, "tx_bytes": 20000}
	}`)

	curNow := time.Unix(1763600000, 0)
	downSent := uint64(10240)
	hasTetherBPF := true
	snaps := newDPVerifySnapshotStore()

	env := &dpVerifyEnv{
		HNCDir:            tmp,
		UplinkIface:       "ifb0",
		BPFMACMapPin:      filepath.Join(tmp, "unreadable_mac_map"),
		BPFIPMapPin:       filepath.Join(tmp, "unreadable_ip_map"),
		BPFTetherLimitPin: filepath.Join(tmp, "fake_tether_limit"),
		Now:               func() time.Time { return curNow },
		ReadFile: func(p string) ([]byte, error) {
			if strings.Contains(p, "unreadable_") {
				return nil, errors.New("permission denied")
			}
			return os.ReadFile(p)
		},
		Exists: func(p string) bool {
			if strings.Contains(p, "unreadable_") {
				return true
			}
			if strings.Contains(p, "fake_tether_limit") {
				return hasTetherBPF
			}
			_, err := os.Stat(p)
			return err == nil
		},
		Ifindex: func(ifc string) int {
			if ifc == "wlan2" {
				return 11
			}
			return 12
		},
		DumpHTBNetlink: func(ifindex int) (map[string]TCClassStats, error) {
			if ifindex == 11 {
				return map[string]TCClassStats{
					"1:1":   {ClassID: "1:1", ParentID: "root", SentBytes: downSent},
					"1:100": {ClassID: "1:100", ParentID: "1:1", CeilKbps: 20000, SentBytes: downSent, SentPkts: 40},
				}, nil
			}
			return map[string]TCClassStats{
				"1:1":   {ClassID: "1:1", ParentID: "root", SentBytes: 2048},
				"1:100": {ClassID: "1:100", ParentID: "1:1", CeilKbps: 10000, SentBytes: 2048, SentPkts: 10},
			}, nil
		},
		RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
			joined := name + " " + strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "tc filter show dev wlan2 ingress"):
				return "filter protocol all pref 2 matchall action mirred (Egress Redirect to device ifb0)", nil
			case strings.Contains(joined, "tc filter show dev wlan2"):
				return "filter parent 1: protocol all pref 50 fw chain 0 handle 0x00810000/0x00ff0000 fw classid 1:100\n", nil
			case strings.Contains(joined, "tc filter show dev ifb0"):
				return "filter parent 1: protocol all pref 50 fw chain 0 handle 0x00810000/0x00ff0000 fw classid 1:100\n", nil
			}
			return "", nil
		},
		Snaps: snaps,
	}

	dpUseSynchronousCounters(env)
	// 1. 首帧建基线 + 验证 BPF Map 不可读时诚实置 BpfMapReadable=false 且条目数为 0 (绝不拿 rules.json 条数冒充!)
	rep1 := runDataplaneVerify(env, dpVerifyOptions{})
	if rep1.BPFMaps.BpfMapReadable || rep1.BPFMaps.MACMarkEntries != 0 || rep1.BPFMaps.IPMarkEntries != 0 {
		t.Fatalf("unreadable BPF maps must set BpfMapReadable=false and 0 entries (no dpCountSyncedSpecs fake fallback), got %+v", rep1.BPFMaps)
	}

	// 2. 第二帧(+2s): 客户端实际收发暴涨 +512 KiB (524288 B >= 64 KiB), 但 HTB 仅有 +4 KiB TCP 握手小包经过 (< 30%)!
	//    旧代码因 htbDelta=4096>0 会误判为 "hit", 新逻辑必须判为 Verdict="bypass", ReasonCode="tether_bpf_bypass"!
	curNow = curNow.Add(2 * time.Second)
	downSent += 4096
	mustWrite("data/devices.json", `{
		"aa:bb:cc:dd:ee:11": {"ip": "192.168.43.111", "online": true, "rx_bytes": 624288, "tx_bytes": 20000}
	}`)
	rep2 := runDataplaneVerify(env, dpVerifyOptions{})
	if len(rep2.Devices) != 1 {
		t.Fatalf("expected 1 device, got %d", len(rep2.Devices))
	}
	dev := rep2.Devices[0]
	if dev.Verdict != "bypass" || dev.ReasonCode != "tether_bpf_bypass" {
		t.Fatalf("expected Verdict='bypass' ReasonCode='tether_bpf_bypass' on 0.78%% HTB capture, got %+v", dev)
	}
	if dev.Advice != dpBypassDualPathAdvice || rep2.Summary.Advice != dpBypassDualPathAdvice || rep2.Advice != dpBypassDualPathAdvice {
		t.Fatalf("expected dual-path bypass advice in device/summary/report, got dev=%q sum=%q rep=%q",
			dev.Advice, rep2.Summary.Advice, rep2.Advice)
	}

	// 3. 无 tether BPF 映射的异构硬件快径(如联发科 HNAT/MDDP)同样比例截流 -> ReasonCode="hw_offload_bypass"
	hasTetherBPF = false
	curNow = curNow.Add(2 * time.Second)
	downSent += 2048
	mustWrite("data/devices.json", `{
		"aa:bb:cc:dd:ee:11": {"ip": "192.168.43.111", "online": true, "rx_bytes": 924288, "tx_bytes": 20000}
	}`)
	rep3 := runDataplaneVerify(env, dpVerifyOptions{})
	if rep3.Devices[0].Verdict != "bypass" || rep3.Devices[0].ReasonCode != "hw_offload_bypass" {
		t.Fatalf("expected Verdict='bypass' ReasonCode='hw_offload_bypass' without tether BPF, got %+v", rep3.Devices[0])
	}

	// 只读不到上行时，诊断必须区分「未知」和「队列确实缺失」。
	originalDump, originalRunCmd := env.DumpHTBNetlink, env.RunCmd
	env.DumpHTBNetlink = func(idx int) (map[string]TCClassStats, error) {
		if idx == 12 {
			return nil, errors.New("netlink EPERM")
		}
		return originalDump(idx)
	}
	env.RunCmd = func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "tc" && strings.Join(args, " ") == "-s class show dev ifb0" {
			return "", errors.New("tc EPERM")
		}
		return originalRunCmd(ctx, name, args...)
	}
	if dev := runDataplaneVerify(env, dpVerifyOptions{}).Devices[0]; dev.Verdict != "unavailable" || dev.ReasonCode != "tc_up_read_failed" {
		t.Fatalf("unreadable uplink was misclassified: %+v", dev)
	}

	// 4. 当 tc 和 Netlink 读取均失败时 -> 必须返回 Verdict="unavailable" 而非 "idle"!
	env.DumpHTBNetlink = func(int) (map[string]TCClassStats, error) {
		return nil, errors.New("netlink EPERM")
	}
	env.RunCmd = func(_ context.Context, _ string, _ ...string) (string, error) {
		return "", errors.New("tc/iptables exec EACCES")
	}
	curNow = curNow.Add(2 * time.Second)
	repUnavail := runDataplaneVerify(env, dpVerifyOptions{})
	if repUnavail.Devices[0].Verdict != "unavailable" || repUnavail.Summary.OverallStatus != "unavailable" {
		t.Fatalf("expected Verdict='unavailable' and OverallStatus='unavailable' on tc read failure, got dev=%+v sum=%+v",
			repUnavail.Devices[0], repUnavail.Summary)
	}
}

func TestDataplaneQueueAvailableAndRateWindow(t *testing.T) {
	raw := map[string]HTBClassStat{
		"1:5": {ClassID: "1:5", QueueStatsPresent: true, Backlog: 8192, QLen: 4},
		"1:6": {ClassID: "1:6", QueueStatsPresent: true},
		"1:7": {ClassID: "1:7"},
	}
	stats := dpConvertHTBClassStatsMap(raw)
	if q := stats["1:5"].Queue; q == nil || q.BacklogBytes != 8192 || q.QLen != 4 {
		t.Fatalf("netlink queue was lost: %+v", q)
	}
	if stats["1:6"].Queue == nil || stats["1:7"].Queue != nil {
		t.Fatal("empty and unavailable queues must be distinct")
	}
	shell := tcstats.ParseClasses("class htb 1:5 root\n backlog 8192b 4p\n")
	if q := shell["1:5"].Queue; q == nil || *q != *stats["1:5"].Queue {
		t.Fatalf("shell queue: %+v", q)
	}

	store := newDPVerifySnapshotStore()
	now := time.Now()
	if _, _, _, ok := store.observeAndDiff("1:5", now, 1024, 0); ok {
		t.Fatal("first sample has no rate")
	}
	if _, _, _, ok := store.observeAndDiff("1:5", now.Add(20*time.Millisecond), 1024, 0); ok {
		t.Fatal("sample window too short")
	}
	if _, _, rate, ok := store.observeAndDiff("1:5", now.Add(60*time.Millisecond), 1024, 0); !ok || rate != 0 {
		t.Fatalf("valid idle measurement: %v, %v", rate, ok)
	}
}
