//go:build linux && !android

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestFilterCapabilitiesRejectSpecialFiles(t *testing.T) {
	dir, _ := filterEnv(t)
	for _, test := range []struct {
		name string
		read func(string) string
	}{
		{"connblock_caps.json", connBlockDNSLayer},
		{"encdns_caps.json", encdnsStringLayer},
	} {
		path := filepath.Join(dir, "run", test.name)
		if err := syscall.Mkfifo(path, 0600); err != nil {
			t.Fatal(err)
		}
		done := make(chan string, 1)
		go func() { done <- test.read(dir) }()
		select {
		case status := <-done:
			if status != "unknown" {
				t.Fatal("unexpected capability", status)
			}
		case <-time.After(time.Second):
			// 退化版本若在 open 阻塞，配对写端并关闭，测试退出后不遗留阻塞读者。
			if f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NONBLOCK, 0600); err == nil {
				_ = f.Close()
			}
			t.Fatal("capability lookup hung on FIFO", path)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		filterWrite(t, path, `{"dns_layer":true,"string_layer":true}`+strings.Repeat(" ", 16384))
		if got := test.read(dir); got != "unknown" {
			t.Fatal("oversized capability accepted", got)
		}
		filterWrite(t, path, `{"dns_layer":true,"string_layer":true}`)
		if got := test.read(dir); got != "available" {
			t.Fatal(got)
		}
	}
}

// Go 动作 → 仓库中真实脚本 → 仅在临时目录中读写的双栈文本表。
// 子进程 PATH 只有白名单中的文件工具和模拟 iptables，不能回退宿主网络工具。
// 本测试核对协议、失败后同值重试和双栈解释，不证明 Android 内核流量效果。
func filterScriptEnv(t *testing.T) (string, *server) {
	t.Helper()
	dir, s := filterEnv(t)
	if err := os.Mkdir(filepath.Join(dir, "logs"), 0700); err != nil {
		t.Fatal(err)
	}
	// 生命周期初始化保有空白名单链，开关只应增删其中规则。
	for _, name := range []string{"iptables.filter", "ip6tables.filter"} {
		filterWrite(t, filepath.Join(dir, "run", name), "-P FORWARD ACCEPT\n-P INPUT ACCEPT\n-N HNC_WHITELIST\n-A FORWARD -j HNC_WHITELIST\n-A FORWARD -j EXTERNAL_CHAIN\n")
	}
	mock := filepath.Join(dir, "mock")
	if err := os.Mkdir(mock, 0700); err != nil {
		t.Fatal(err)
	}
	tools := "sh awk base64 basename cat chmod cksum cmp cp cut date dd dirname env expr find flock grep head id ln ls mkdir mktemp mv od paste printf readlink rm rmdir sed seq sleep sort stat tail tee timeout touch tr uname uniq wc xargs"
	for _, name := range strings.Fields(tools) {
		path := filepath.Join("/usr/bin", name)
		if _, err := os.Stat(path); err != nil {
			path = filepath.Join("/bin", name)
		}
		if err := os.Symlink(path, filepath.Join(mock, name)); err != nil {
			t.Fatal(err)
		}
	}
	helper := filepath.Join("..", "..", "test", "helpers", "iptables_mock.sh")
	cmd := exec.Command("/bin/sh", "-c", `. "$1" && install_iptables_mock "$2"`, "sh", helper, mock)
	cmd.Env = []string{"PATH=" + mock, "HNC_TEST_SH=/bin/sh", "HNC_DIR=" + dir}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("install mock %s: %v", out, err)
	}
	for _, name := range []string{"iptables", "ip6tables"} {
		st, err := os.Lstat(filepath.Join(mock, name))
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0100 == 0 {
			t.Fatal("missing isolated table mock", name)
		}
	}
	for _, name := range strings.Fields("hnc_env.sh hnc_json hnc_lock.sh hnc_filter_verify.sh iptables_manager.sh tc_ownership.sh tc_restore_plan.sh json_guard.sh whitelist_sync.sh quic_block_sync.sh encdns_sync.sh connblock_sync.sh") {
		b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_sync.sh") || name == "iptables_manager.sh" {
			b = append([]byte(`export PATH="$HNC_DIR/mock" HNC_SKIP_PATH_HARDENING=1 HNC_TEST_MODE=1
export HNC_IPT="$HNC_DIR/mock/iptables" HNC_IP6T="$HNC_DIR/mock/ip6tables" HNC_IPT_WAIT_OVERRIDE=""
export HNC_ENCDNS_LIST="$HNC_DIR/data/list.txt" MOCK_LOG="$HNC_DIR/mock.log"
`), b...)
		}
		if err := os.WriteFile(filepath.Join(dir, "bin", name), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	filterWrite(t, filepath.Join(dir, "data", "list.txt"), "example.org\n1.1.1.1\n2606:4700:4700::1111\n")
	filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
	return dir, s
}

func TestFilterShellReadback(t *testing.T) {
	dir, s := filterScriptEnv(t)
	on, off := map[string]string{"enabled": "true"}, map[string]string{"enabled": "false"}
	fault := filepath.Join(dir, "ipt.fault")
	run := func(label string, r actionResp, status string) {
		t.Helper()
		t.Logf("%s: %+v", label, r)
		if r.Status != status || r.OK != (status == "verified" || status == "pending_sync") {
			log, _ := os.ReadFile(filepath.Join(dir, "mock.log"))
			if len(log) > 1100 {
				log = log[len(log)-1100:]
			}
			t.Fatalf("%s wanted %s %+v\n%s", label, status, r, log)
		}
	}
	filterWrite(t, fault, "absent ip6tables filter -S\n")
	run("isolation single stack", actionClientIsolationSet(s, on), "partial")
	if err := os.Remove(fault); err != nil {
		t.Fatal(err)
	}
	run("isolation recovered", actionClientIsolationSet(s, on), "verified")
	filterWrite(t, fault, "drop iptables filter -X HNC_ISOLATE\n")
	run("isolation cleanup lost", actionClientIsolationSet(s, off), "partial")
	if err := os.Remove(fault); err != nil {
		t.Fatal(err)
	}
	run("isolation off", actionClientIsolationSet(s, off), "verified")
	run("whitelist on", actionWhitelistSet(dir, on), "verified")
	run("whitelist off", actionWhitelistSet(dir, off), "verified")
	filterWrite(t, fault, "absent ip6tables filter -S\n")
	run("QUIC single stack", actionQUICBlockSet(dir, on), "partial")
	if err := os.Remove(fault); err != nil {
		t.Fatal(err)
	}
	run("QUIC recovered", actionQUICBlockSet(dir, on), "verified")
	run("QUIC off", actionQUICBlockSet(dir, off), "verified")
	policy := map[string]string{"policy": "strict"}
	filterWrite(t, fault, "drop ip6tables filter -A HNC_ENCDNS_STRICT\n")
	run("DNS acknowledgement lost", actionEncdnsSet(s, policy), "partial")
	if err := os.Remove(fault); err != nil {
		t.Fatal(err)
	}
	run("DNS recovered", actionEncdnsSet(s, policy), "verified")
	run("DNS off", actionEncdnsSet(s, map[string]string{"policy": "off"}), "verified")
	block := map[string]string{"mac": filterMAC, "kind": "domain", "value": "example.org"}
	filterWrite(t, fault, "deny ip6tables filter -S\n")
	run("connection read denied", actionConnBlockAdd(s, block), "partial")
	if err := os.Remove(fault); err != nil {
		t.Fatal(err)
	}
	run("connection recovered", actionConnBlockAdd(s, block), "verified")
	run("connection cleared", actionConnBlockDel(s, block), "verified")
	for _, name := range []string{"iptables.filter", "ip6tables.filter"} {
		body := filterRead(t, filepath.Join(dir, "run", name))
		if !strings.Contains(body, "-A FORWARD -j EXTERNAL_CHAIN") {
			t.Fatal("foreign entry lost", body)
		}
		for _, prefix := range []string{"HNC_CONNBLK", "HNC_ENCDNS", "HNC_QUIC", "-A HNC_WHITELIST"} {
			if strings.Contains(body, prefix) {
				t.Fatalf("%s still contains %s:\n%s", name, prefix, body)
			}
		}
	}
}
