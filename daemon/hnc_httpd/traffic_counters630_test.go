package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

func TestPuIncompleteTransmit630(t *testing.T) {
	dir, e, _, _ := usageDual630(t)
	frame := func(tx uint64) []byte { return fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + 8*mib, tx}}) }
	raw := frame(512 * mib)
	e.env.readNetDev = func() ([]byte, error) { return raw, nil }
	e.tick(calNow.Add(-2 * time.Minute))
	e.flush(calNow.Add(-2 * time.Minute))
	// 实际为 53 开头的九位数，读到第二位即中断。
	raw = []byte(fmt.Sprintf("rmnet_data0: %d 1 0 0 0 0 0 0 53", 1+8*mib))
	if puParseNetDev(raw)["rmnet_data0"][1] != 53 {
		t.Fatal("只读诊断仍应可见已解析字段")
	}
	if e.tick(calNow.Add(-time.Minute)) != nil {
		t.Fatal("用残缺的发包字节重置了上次采样")
	}
	e.flush(calNow.Add(-time.Minute))
	raw = frame(520 * mib)
	next := newPuEngine(dir, e.env)
	if got := next.tick(calNow)["cell"]; got != [2]uint64{0, 8 * mib} {
		t.Fatalf("恢复差分 %v，期望 [0 8MiB]", got)
	}
	next.flush(calNow)
	d, ok := puLoadDay(dir, calNow.Format("20060102"))
	if !ok || d.Cell["2|B"] != [2]uint64{8 * mib, 520 * mib} {
		t.Fatalf("异常账单 %+v", d)
	}
	if _, ok := puNetDevSnapshot(append(frame(520*mib), frame(5)...)); ok {
		t.Fatal("重名接口不可参与计费")
	}
	if _, ok := puNetDevSnapshot([]byte("rmnet_data0: 1 1 0 0 0 0 0 0 2 1\n")); !ok {
		t.Fatal("旧版精简输入无法识别")
	}
}

func TestRateObservation630(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const mac = "02:5a:00:00:00:01"
		s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
		path := filepath.Join(s.hncDir, "data", "devices.json")
		sample := func(iface, ip, rx, tx string, wantRX, wantTX int64) {
			t.Helper()
			if rx != "" {
				writeFileT(t, path, fmt.Sprintf(`{"%s":{"iface":"%s","ip":"%s","rx_bytes":%s,"tx_bytes":%s}}`, mac, iface, ip, rx, tx))
				s.jsonCache.Invalidate(path)
			}
			s.sampleRatesOnce()
			if got := s.rates[mac]; got != (rateOut{rxBps: wantRX, txBps: wantTX}) {
				t.Fatalf("%s %s %s/%s 速率 %+v，期望 %d/%d", iface, ip, rx, tx, got, wantRX, wantTX)
			}
			time.Sleep(2 * time.Second)
		}
		const ip = "192.0.2.11"
		sample("wlan2", ip, "10000", "6000", 0, 0)
		sample("wlan2", ip, "12000", "6600", 1000, 300)
		sample("wlan2", ip, "null", "6800", 1000, 300)
		sample("wlan2", ip, "13000", "7000", 250, 100)
		sample("wlan2", ip, "1", "8000", 0, 500)
		sample("wlan2", ip, "1.5", "8500", 0, 500)
		sample("wlan2", ip, "401", "-1", 0, 500)
		sample("wlan2", ip, "601", "8600", 100, 100)
		sample("wlan3", ip, "600001", "120000", 0, 0)
		sample("wlan3", "192.0.2.13", "700001", "220000", 0, 0)
		sample("wlan3", "192.0.2.13", "700201", "220800", 100, 400)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		sample("", "", "", "", 100, 400)
		time.Sleep(6 * time.Second)
		sample("", "", "", "", 0, 0)
		sample("wlan3", "192.0.2.13", "700201", "220800", 0, 0)
		sample("wlan4", ip, "9007199254740993", "0", 0, 0)
		sample("wlan4", ip, "9007199254740995", "0", 1, 0)
		time.Sleep(121 * time.Second)
		sample("wlan4", ip, "9007199254840995", "0", 0, 0)
	})
}

// 真实的设备表渲染与两处消费者一起验证，看门狗重启时保留有效基线。
func TestRateUsageColdStart630(t *testing.T) {
	const mac, ip = "02:5a:00:00:00:01", "192.0.2.7"
	root := t.TempDir()
	path := filepath.Join(root, "data", "devices.json")
	s := &server{hncDir: root, jsonCache: newJSONFileCache()}
	c := &limitCtl{hncDir: root}
	u := usageAcc{}
	now := time.Now()
	table := devscan.NewTable("wlan2", 7)
	if !table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, now) {
		t.Fatal("设备未入表")
	}
	for i, rx := range []int64{4700, -1, 4700, 4801} {
		var counters map[string][2]int64
		if rx >= 0 {
			counters = map[string][2]int64{ip: {rx, 3400}}
		}
		writeFileT(t, path, string(table.RenderObservedJSON(counters, nil, table.SnapshotStatsOwners())))
		s.jsonCache.Invalidate(path)
		s.sampleRatesOnce()
		observed, ok := c.readDevices(false, now)
		d, present := observed[mac]
		if !ok || !present || d.hasCnt != (rx >= 0) {
			t.Fatalf("第 %d 帧可用性异常 %+v", i, d)
		}
		if d.hasCnt {
			u.addObserved(d, "day", "month", time.Unix(0, 0), 0, now.Unix())
		}
		if i < 3 && (s.rates[mac] != (rateOut{}) || u.MonthBytes != 0) {
			t.Fatalf("恢复时重复统计 %+v %+v", s.rates[mac], u)
		}
	}
	if u.MonthRx != 101 || u.MonthTx != 0 || u.MonthBytes != 101 {
		t.Fatalf("新增流量结算错误 %+v", u)
	}
}

// 单独时间损坏时仍能读出计数，不能用它切换配额基线或提前扣款。
func TestRateInvalidTime630(t *testing.T) {
	now := time.Now()
	c := &limitCtl{hncDir: t.TempDir()}
	var u usageAcc
	frame := func(seen string, rx int) {
		t.Helper()
		writeFileT(t, filepath.Join(c.hncDir, "data", "devices.json"),
			fmt.Sprintf(`{"%s":{%s"rx_bytes":%d,"tx_bytes":100}}`, listingMAC620, seen, rx))
		devs, ok := c.readDevices(false, now)
		d := devs[listingMAC620]
		if !ok || !d.hasCnt || d.rx != int64(rx) {
			t.Fatalf("计数读取失败 %+v", d)
		}
		u.addObserved(d, "day", "month", time.Unix(0, 0), 0, now.Unix())
	}
	frame("", 500)
	frame(`"last_seen":null,`, 900)
	frame(fmt.Sprintf(`"last_seen":%d,`, now.Unix()+60), 100)
	if u.PrevRx != 500 || u.DayBytes != 0 || u.MonthBytes != 0 {
		t.Fatalf("异常样本影响用量或基线 %+v", u)
	}
	frame(fmt.Sprintf(`"last_seen":%d,`, now.Unix()), 563)
	if u.DayBytes != 63 || u.MonthBytes != 63 {
		t.Fatalf("有效增量未正常恢复 %+v", u)
	}
}
