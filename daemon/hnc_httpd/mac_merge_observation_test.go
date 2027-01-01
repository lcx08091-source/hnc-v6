package main

import (
	"os"
	"testing"
	"time"
)

func TestMergeIdentityDelayedObservation(t *testing.T) {
	for _, mode := range []string{"常规拆分", "别名短时缺失", "采样后拆分"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := identityServer(t, map[string]string{})
			at := time.Now().Truncate(time.Second)
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			f.Profiles[identityA] = identityProfile(at.Unix())
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			mmWrite(t, dir, "data/device_ident_override.json", map[string]any{identityA: map[string]any{"type": "tablet", "model": "Sample09", "ts": at.Unix() - 200}})
			mergeAt(t, s, identityA, identityB, at)
			observeIdentity(t, dir, s, identityB, at.Unix()+1)
			pending := collectMacObs(dir, nil)
			if mode == "别名短时缺失" {
				name := macAliasesPath(dir)
				if err := os.Rename(name, name+".old"); err != nil {
					t.Fatal(err)
				}
				s.macMergeStep(at.Add(2*time.Second), nil)
				if err := os.Rename(name+".old", name); err != nil {
					t.Fatal(err)
				}
			}
			if r := dispatchAction(s, "device_unmerge", map[string]string{"from_mac": identityA, "to_mac": identityB}, false); !r.OK {
				t.Fatal(r)
			}
			if mode == "采样后拆分" {
				s.macMergeStep(at.Add(3*time.Second), pending)
			}
			got := loadMacMergeFile(dir).Profiles[identityB]
			if got == nil || got.DHCPName != "Home-Tab-09" || got.Model != "" || got.Type != "" {
				t.Fatalf("目标应保留自己上报的同名主机名，不能复用已归还来源的型号和类型 %+v", got)
			}
		})
	}
}

func TestMergeIdentitySharedSource(t *testing.T) {
	for _, mode := range []string{"唯一在线目标", "两个同分在线目标", "锁内出现第二个目标", "高分目标地址更大"} {
		t.Run(mode, func(t *testing.T) {
			both := mode == "两个同分在线目标" || mode == "高分目标地址更大"
			dir, s := identityServer(t, map[string]string{identityA: "原主人"})
			at := time.Now().Truncate(time.Second)
			f := loadMacMergeFile(dir)
			f.Bootstrapped = true
			f.Profiles[identityA] = identityProfile(at.Unix())
			rows := map[string]any{}
			for mac, ip := range map[string]string{identityB: "192.168.43.15", identityC: "192.168.43.16"} {
				p := identityProfile(at.Unix())
				p.FirstSeen, p.LastSeen, p.New = at.Unix()-10, at.Unix(), true
				if mode == "高分目标地址更大" && mac == identityB {
					p.MDNSName, p.Type = "", ""
				}
				f.Profiles[mac] = p
				if both || mac == identityC {
					rows[mac] = map[string]any{"mac": mac, "ip": ip, "online": true, "last_seen": at.Unix()}
				}
			}
			if err := saveMacMergeFile(dir, f); err != nil {
				t.Fatal(err)
			}
			mmWrite(t, dir, "data/devices.json", rows)
			s.macMergeStep(at, collectMacObs(dir, nil))
			for _, mac := range []string{identityB, identityC} {
				cs := loadMacMergeFile(dir).Suggestions[mac]
				score := 100
				if mode == "高分目标地址更大" && mac == identityB {
					score = 88
				}
				manual := mode == "两个同分在线目标" || score == 88
				if len(cs) != 1 || cs[0].OldMAC != identityA || cs[0].Score != score || cs[0].ManualReview != manual {
					t.Fatalf("未形成同分建议 %s %v", mac, cs)
				}
			}
			if mode == "锁内出现第二个目标" {
				rows[identityB] = map[string]any{"mac": identityB, "ip": "192.168.43.15", "online": true, "last_seen": at.Unix()}
				mmWrite(t, dir, "data/devices.json", rows)
			}
			s.rmacReconcile(at)
			want := identityC
			if mode == "两个同分在线目标" || mode == "锁内出现第二个目标" {
				want = identityA
			}
			checkIdentityOwner(t, dir, want)
			if actual := mmRead(t, dir, deviceNamesRelPath); len(actual) != 1 || actual[want] != "原主人" {
				t.Errorf("新地址歧义仍按地址顺序继承备注 %v，期望持有者 %s", actual, want)
			}
		})
	}
}
