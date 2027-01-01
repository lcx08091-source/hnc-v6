package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestAppCorrectionReadFailure(t *testing.T) {
	dir, s := setupAppCtlDir(t)
	dpiUserRulesReset()
	t.Cleanup(dpiUserRulesReset)
	const mac, host = "aa:bb:cc:00:00:01", "v26.solo-stream.example.net"
	correctForTest(t, s, map[string]string{"app_id": "wechat", "name": host, "kinds": "domain"})
	if r := actionCategoryBlockSet(s, map[string]string{"mac": mac, "category": "video", "enabled": "true"}); !r.OK {
		t.Fatal(r)
	}
	tk := newDNSTakeover(s)
	defer tk.cancel()
	check := func(phase string, want, pending bool) {
		t.Helper()
		s.connBlockRefresh()
		tk.refreshBlocklist(time.Now())
		if tk.blk == nil || !tk.blk.match(mac, "other.solo-stream.example.net") {
			t.Fatalf("%s 同级域名未保留", phase)
		}
		dns := tk.blk.match(mac, host)
		wire := buildDNSBlockSet(strings.Split(readFileStr(connBlocksDNS(dir)), "\n"), encdnsConf{}, nil).match(mac, host)
		ip := strings.Contains(readFileStr(connBlocksFlat(dir)), mac+" 198.51.100.11\n")
		view, ok, syncPending := s.appControlsView(time.Now())
		if !ok || view[mac]["category_blocks"].([]map[string]interface{})[0]["enforced"] != !pending {
			t.Errorf("%s 类别状态与同步结果不符 %+v", phase, view)
		}
		if _, available, blockedPending := s.blocksForAPI(mac, time.Now()); available != !pending || blockedPending != pending {
			t.Errorf("%s 连接列表可用=%v，待同步=%v", phase, available, blockedPending)
		}
		if dns != want || wire != want || ip != want || syncPending != pending {
			t.Errorf("%s 纠正域名 DNS=%v，规则表=%v，IP=%v，待同步=%v，应为命中 %v 待同步 %v", phase, dns, wire, ip, syncPending, want, pending)
		}
	}
	check("纠正生效", false, false)
	path := dpiUserRulesPath(dir)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	check("纠正文件暂不可读", false, true)
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	check("原件恢复", false, false)
	if r := actionDPICorrectDel(s, map[string]string{"all": "true"}); !r.OK {
		t.Fatal(r)
	}
	check("明确撤销", true, false)
}
