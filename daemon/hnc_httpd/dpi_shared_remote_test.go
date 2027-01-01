package main

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPISharedRemoteAttribution(t *testing.T) {
	for _, remote := range []string{"203.0.113.117", "2001:db8::117"} {
		t.Run(remote, func(t *testing.T) {
			s := correctionServer(t)
			dpiUserRulesReset()
			t.Cleanup(dpiUserRulesReset)
			oldModel := fgSt
			fgSt = newFgModel()
			t.Cleanup(func() { fgSt = oldModel })
			now := time.Now()
			const srcA, srcB, srcC = "192.168.43.11", "192.168.43.12", "192.168.43.13"
			const macC = "aa:bb:cc:00:00:03"
			writer := output.NewIPAppMap()
			writer.SetPath(filepath.Join(s.hncDir, "run", "ip_app_map.json"))
			writer.Record(remote, "douyin", "抖音", "video", now.Unix(), "tls", fptMAC1)
			writer.Record(remote, "wechat", "微信", "social", now.Unix()-1, "tls", fptMAC2)
			writer.Record(remote, "game_x", "游戏", "game", now.Unix()-2, "flow", "ip:"+srcA)
			writer.Record(remote, "legacy", "旧观察", "game", now.Unix()-3, "flow")
			if err := writer.Flush(now); err != nil {
				t.Fatal(err)
			}
			names, apps := s.currentAppEvidence()
			check := func(mac, src, want string) {
				t.Helper()
				fa, fn := dpiFlowEvidence(mac, src, remote, apps, names)
				a, _ := fpFor(s.hncDir).attribute("tcp|"+src+"|40001|"+remote+"|443", fa, fn, now, mac)
				if a.App.ID != want {
					t.Errorf("客户端 %s 地址 %s 归属为 %q，期望 %q", mac, src, a.App.ID, want)
				}
			}
			check(fptMAC1, srcA, "douyin")
			check(fptMAC2, srcB, "wechat")
			check(macC, srcC, "")
			check("", srcA, "game_x")
			check(selfDPIClient, srcA, "")
			at := time.Date(2027, 1, 1, 11, 0, 10, 0, time.UTC)
			d := newDay("20270101")
			deltas := []appUsageDelta{{Src: srcA, Dst: remote, Up: 8192}, {Src: srcB, Dst: remote, Up: 9000}, {Src: srcC, Dst: remote, Up: 10000}}
			owners := map[string]string{srcA: fptMAC1, srcB: fptMAC2, srcC: macC}
			st := newIdentState()
			st.infer[fptMAC2+"|"+remote] = identInfer{app: ipApp{ID: "old_guess", Category: "video"}, exp: at.Add(time.Minute)}
			ix := st.observe(at, deltas, nil, nil, owners, apps, names)
			appUsageRecordIdent(d, deltas, owners, apps, names, at, 10, ix)
			for key, want := range map[string]uint64{fptMAC1 + "|douyin": 8192, fptMAC2 + "|wechat": 9000, macC + "|" + appUnknownID: 10000} {
				sec := uint32(10)
				if want == 10000 {
					sec = 0
				}
				if d.Hours["11"][key][0] != want || d.Active["11"][key] != sec {
					t.Errorf("%s 应为 %d 字节 %d 秒，实际 %v %v", key, want, sec, d.Hours, d.Active)
				}
			}
			x := connSources{apps: appControlsFile{CategoryBlocks: []categoryBlock{
				{MAC: fptMAC1, Category: "video"}, {MAC: fptMAC2, Category: "social"}, {MAC: macC, Category: "social"},
			}}}
			blocks, err := s.effectiveBlocks(x, now)
			if err != nil {
				t.Fatal(err)
			}
			ips := s.expandConnBlocks(blocks)
			if !slices.Equal(ips, []string{fptMAC1 + " " + remote, fptMAC2 + " " + remote}) {
				t.Errorf("类别目标 %v", ips)
			}
			correctForTest(t, s, map[string]string{"scope": "device", "mac": fptMAC1, "dst_ip": remote, "dst_port": "443", "app_id": "game_x"})
			check(fptMAC1, srcA, "game_x")
			check(fptMAC2, srcB, "wechat")
			if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
				t.Fatal(r)
			}
			check(fptMAC1, srcA, "douyin")

			// 同一个应用共享地址时，地址重新排序也不能丢掉另一台设备。
			const common = "203.0.113.118"
			writer.Record(common, "wechat", "微信", "social", now.Unix(), "tls", fptMAC1)
			writer.Record(common, "wechat", "微信", "social", now.Unix()+1, "tls", fptMAC2)
			if err := writer.Flush(now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			_, apps = s.currentAppEvidence()
			for _, mac := range []string{fptMAC1, fptMAC2} {
				scoped, _ := dpiFlowEvidence(mac, "", common, apps, nil)
				if scoped[common].Client != mac || scoped[common].ID != "wechat" {
					t.Errorf("同应用缺少 %s 的归属", mac)
				}
			}
		})
	}
}
