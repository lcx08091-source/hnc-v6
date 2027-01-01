package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

// 首次改名前、两次改名之间、第二次改名后分别触发真实脚本，避免测试依赖机器速度。
func TestDPIRulePublishOrder(t *testing.T) {
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	importer := filepath.Join(repo, "bin", "dpi_rules_import.sh")
	factory := filepath.Join(repo, "data", "dpi_rules.d")
	shipped, err := filepath.Glob(filepath.Join(factory, "*.json"))
	if err != nil || len(shipped) == 0 {
		t.Fatal("没有出厂分包")
	}
	for _, phase := range []string{"before", "between", "after", "interrupted"} {
		t.Run(phase, func(t *testing.T) {
			root, _ := packFixture(t)
			rt := rpRulesDir(root)
			rpWrite(t, userRulesPath(root), dpiUserRules)
			hook := filepath.Join(root, "mv")
			rpWrite(t, hook, `#!/bin/sh
set -eu
attempt() {
    for cmd in --export --reset --stdin; do
        if sh "$IMPORTER" "$cmd" < "$HNC_DIR/new" > "$HNC_DIR/out" 2>&1; then echo "$cmd accepted" >> "$HNC_DIR/ops"
        elif grep -q '规则正在更新' "$HNC_DIR/out"; then echo "$cmd busy" >> "$HNC_DIR/ops"; fi
    done
}
if [ "$1" = "$RT" ]; then
    [ "$PHASE" != before ] || attempt
    "$REAL_MV" "$@"
    [ "$PHASE" != between ] || attempt
elif [ "$2" = "$RT" ] && [ "$PHASE" = after ]; then
    "$REAL_MV" "$@"
    attempt
else
    exec "$REAL_MV" "$@"
fi
`)
			if err := os.Chmod(hook, 0700); err != nil {
				t.Fatal(err)
			}
			rpWrite(t, filepath.Join(root, "new"), dpiNewRules)
			run := func(script string, args ...string) []byte {
				t.Helper()
				cmd := exec.Command("sh", append([]string{script}, args...)...)
				cmd.Env = []string{"PATH=" + root + ":" + os.Getenv("PATH"), "HNC_DIR=" + root, "HNC_TEST_MODE=1", "HNC_DPI_RULES_NO_REBIND=1", "MODDIR=" + repo, "RT=" + rt, "PHASE=" + phase, "IMPORTER=" + importer, "REAL_MV=" + mv}
				raw, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("%s %v %v %s", script, args, err, raw)
				}
				return raw
			}
			if phase == "interrupted" {
				if err := os.Rename(rt, filepath.Join(root, "etc", ".dpi_rules_sync.old.123")); err != nil {
					t.Fatal(err)
				}
				if string(run(importer, "--export")) != dpiUserRules {
					t.Fatal("只读导出未找到原件")
				}
				if _, err := os.Lstat(rt); !os.IsNotExist(err) {
					t.Fatal("导出新建了运行目录")
				}
			}
			run(filepath.Join(repo, "bin", "dpi_rules_sync.sh"), factory, rt, filepath.Join(repo, "module.prop"))
			if phase != "interrupted" {
				if got := string(packRead(t, filepath.Join(root, "ops"))); got != "--export busy\n--reset busy\n--stdin busy\n" {
					t.Fatalf("写入被撤销或竞争导出空库 %s", got)
				}
			}
			files, err := filepath.Glob(filepath.Join(rt, "*.json"))
			if err != nil || len(files) != len(shipped)+1 || string(run(importer, "--export")) != dpiUserRules {
				t.Fatal(len(files), err)
			}
			if bad, _ := filepath.Glob(filepath.Join(rt, ".dpi_rules_sync.*")); len(bad) > 0 {
				t.Fatalf("出现嵌套目录 %v", bad)
			}
			run(importer, "--reset")
			run(filepath.Join(repo, "bin", "dpi_rules_sync.sh"), factory, rt, filepath.Join(repo, "module.prop"))
			if _, err := os.Stat(userRulesPath(root)); !os.IsNotExist(err) {
				t.Fatal("已重置的自定义规则被还原")
			}
			run(importer, filepath.Join(root, "new"))
			if string(run(importer, "--export")) != dpiNewRules {
				t.Fatal("同步后导入未保留")
			}
		})
	}
}

func TestDPIRulePublishLockAndRecovery(t *testing.T) {
	root, p := packFixture(t)
	dir := rpRulesDir(root)
	old := filepath.Join(root, "etc", ".dpi_rules_sync.old.22")
	rpWrite(t, userRulesPath(root), dpiUserRules)
	release, err := output.LockRuleDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, old); err != nil {
		release()
		t.Fatal(err)
	}
	s := newServer(root)
	if r := actionDiscoverConfirm(s, map[string]string{"id": "app", "name": "阅读", "suffixes": "reader.test"}); r.OK {
		t.Error("目录交换期间确认返回成功")
	}
	if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err == nil {
		t.Error("目录交换期间分享包导入返回成功")
	}
	if resp := actionDPIRulepackExport(s, nil); resp.OK {
		t.Error("目录交换期间不应导出缺失自定义规则的分享包")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("目录交换期间重新创建了规则目录")
	}
	release()
	if resp := actionDPIRulepackExport(s, nil); resp.OK {
		t.Error("尚未恢复的目录不应被当作空库导出")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Error("导出不应触发中断恢复")
	}
	if c, r := packPost(t, root, p); c != 200 || !r.OK {
		t.Fatal(c, r)
	}
	dpiRequireFile(t, root, "etc/dpi_rules.d/99-user-custom.json", dpiUserRules)
	if resp := actionDPIRulepackExport(s, nil); !resp.OK {
		t.Errorf("恢复后导出失败 %+v", resp)
	}
	rpWrite(t, userRulesPath(root), "{")
	if resp := actionDPIRulepackExport(s, nil); resp.OK || !strings.Contains(resp.Error, "99-user-custom.json") {
		t.Errorf("异常自定义规则仍被导出 %+v", resp)
	}
}

func TestRulepackStorageCapacity(t *testing.T) {
	root, p := packFixture(t)
	if err := os.Remove(filepath.Join(rpRulesDir(root), "10-factory.json")); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob("../../data/dpi_rules.d/*.json")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	for _, f := range files {
		rpWrite(t, filepath.Join(rpRulesDir(root), filepath.Base(f)), string(packRead(t, f)))
	}
	p.DomainRules = nil
	for i := 0; i < 1000; i++ {
		p.DomainRules = append(p.DomainRules, rulepackDomain{ID: fmt.Sprintf("book_%04d", i), App: fmt.Sprintf("阅读%d", i), Category: "game", Suffixes: []string{fmt.Sprintf("s%d.book.test", i)}})
	}
	c, r := packPost(t, root, p)
	if c != 200 || r.Added.Suffixes != 1000 || r.Preview == nil || r.Preview.Active == 0 || len(r.Preview.Inactive) == 0 || r.Preview.Active+len(r.Preview.Inactive) != 1000 {
		t.Fatalf("缺少容量说明 %d %+v", c, r.Preview)
	}
	after := func() rpActivation {
		t.Helper()
		sum := rulepackSummary(root, time.Now())
		got, ok := sum["activation"].(rpActivation)
		if !ok || got.Stored != 1000 || got.Active+len(got.Inactive) != got.Stored {
			t.Fatal("状态不可追溯", sum)
		}
		return got
	}
	check := after()
	if check.Active != r.Preview.Active {
		t.Fatal("回执与重读结果不一致")
	}
	if err := os.WriteFile(userRulesPath(root), []byte(dpiUserRules), 0600); err != nil {
		t.Fatal(err)
	}
	with := after()
	if with.Active+1 != check.Active || !strings.HasPrefix(with.Inactive[0], "imp_book_") {
		t.Fatal("未报告被替换的条目")
	}
	if err := os.Remove(userRulesPath(root)); err != nil {
		t.Fatal(err)
	}
	back := after()
	if back.Active != check.Active || strings.Join(back.Inactive, "|") != strings.Join(check.Inactive, "|") {
		t.Fatal("删除用户规则后未恢复")
	}
	rpWrite(t, userRulesPath(root), `{"rules":[{"id":"imp_book_0000","app":"用户覆盖","suffixes":["custom.example"]}]}`)
	shadowed := after()
	if len(shadowed.Shadowed) != 1 || shadowed.Shadowed[0] != "imp_book_0000" || shadowed.Active >= check.Active {
		t.Fatal("同名覆盖被算入可用导入项", shadowed)
	}
	t.Logf("存储=%d 可编译=%d 容量落选=%d 加入自定义规则后=%d 撤销后=%d", check.Stored, check.Active, len(check.Inactive), with.Active, back.Active)
}

func TestRulepackStorageReadOnlyRescue(t *testing.T) {
	root, p := packFixture(t)
	s := newServer(root)
	for _, key := range []string{"domains", "fingerprints", "startup"} {
		path := rpTargets(root)[key]
		raw := append([]byte(`{"旧件":`), bytes.Repeat([]byte{' '}, (4<<20)+1)...)
		rpWrite(t, path, string(raw))
		code, r := packPost(t, root, p)
		if code == 200 || r.OK {
			t.Fatal("越界旧件允许导入")
		}
		if errors := rulepackSummary(root, time.Now())["storage_errors"].(map[string]string); errors[key] == "" {
			t.Fatal("摘要没有标记故障")
		}
		w := httptest.NewRecorder()
		s.apiDPIRulepack(w, httptest.NewRequest("GET", "/api/dpi_rulepack?recover="+key, nil))
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) || !bytes.Equal(packRead(t, path), raw) {
			t.Fatal("原件下载结果不符", w.Code)
		}
		if got := actionDPIRulepackClear(root); !got.OK {
			t.Fatalf("明确清除不可读旧件失败 %+v", got)
		}
	}
}

func TestRulepackStorageInterrupted(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			root, p := packFixture(t)
			if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err != nil {
				t.Fatal(err)
			}
			stage := rpTxnDir(root)
			if err := os.Mkdir(stage, 0700); err != nil {
				t.Fatal(err)
			}
			var changes []rpChange
			var prior [][]byte
			for i, key := range []string{"fingerprints", "startup", "domains"} {
				path := rpTargets(root)[key]
				old := packRead(t, path)
				prior = append(prior, old)
				for _, prefix := range []string{"old.", "undo."} {
					if err := os.Link(path, filepath.Join(stage, prefix+key)); err != nil {
						t.Fatal(err)
					}
				}
				rpWrite(t, filepath.Join(stage, "new."+key), fmt.Sprintf(`{"new":%d}`, i))
				if i < n {
					tmp := filepath.Join(stage, "publish."+key)
					if err := os.Link(filepath.Join(stage, "new."+key), tmp); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(tmp, path); err != nil {
						t.Fatal(err)
					}
				}
				changes = append(changes, rpChange{Key: key, Had: true})
			}
			journal, _ := json.Marshal(changes)
			rpWrite(t, filepath.Join(stage, "pending"), string(journal))
			if err := recoverInterruptedRulepack(root); err != nil {
				t.Fatal(err)
			}
			if err := recoverInterruptedRulepack(root); err != nil {
				t.Fatal(err)
			}
			for i, c := range changes {
				if !bytes.Equal(packRead(t, rpTargets(root)[c.Key]), prior[i]) {
					t.Fatalf("原件没有完整恢复 %s", c.Key)
				}
			}
			if _, err := os.Stat(stage); !os.IsNotExist(err) {
				t.Fatal("恢复后留下未处理日志")
			}
		})
	}
}

// 配置快照与自定义域名分别下载。到空目录恢复两份后，设备名和精确的用户分包均应存在。
func TestRulepackSeparateDomainBackup(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	for _, root := range []string{from, to} {
		for _, script := range []string{"dpi_rules_import.sh", "json_guard.sh", "dpi_rebind.sh"} {
			writeFileT(t, filepath.Join(root, "bin", script), string(packRead(t, filepath.Join("../../bin", script))))
		}
	}
	t.Setenv("HNC_DPI_RULES_NO_REBIND", "1")
	a, b := newServer(from), newServer(to)
	for i := 0; i < 2; i++ {
		resp := actionDiscoverConfirm(a, map[string]string{"id": fmt.Sprintf("group%d", i), "suffixes": fmt.Sprintf("reader%d.example", i), "name": fmt.Sprintf("阅读%d", i), "category": "video"})
		if !resp.OK {
			t.Fatal(resp)
		}
	}
	rpWrite(t, filepath.Join(from, "data/device_names.json"), `{"02:00:00:00:00:01":"测试设备"}`)
	w := httptest.NewRecorder()
	a.apiBackupGet(w, httptest.NewRequest("GET", "/api/backup", nil))
	var bundle V6BackupBundle
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &bundle) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	files, err := validateBackupBundleWithDir(to, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restoreBackupFiles(to, files, false); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(packRead(t, filepath.Join(to, "data/device_names.json")), []byte("测试设备")) {
		t.Fatal("设备名没有恢复")
	}
	download := func() []byte {
		t.Helper()
		w := httptest.NewRecorder()
		a.apiDPIRules(w, httptest.NewRequest("GET", "/api/dpi_rules?download=1", nil))
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || !bytes.Equal(w.Body.Bytes(), packRead(t, userRulesPath(from))) {
			t.Fatalf("原件不符 HTTP=%d len=%d", w.Code, w.Body.Len())
		}
		return w.Body.Bytes()
	}
	raw := download()
	body, _ := json.Marshal(map[string]any{"rules": string(raw), "merge": false})
	r := httptest.NewRequest("POST", "/api/dpi_rules", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-HNC-CSRF", "1")
	w = httptest.NewRecorder()
	b.apiDPIRules(w, r)
	if w.Code != 200 || !bytes.Equal(packRead(t, userRulesPath(to)), raw) || len(b.userRules()) != 2 {
		t.Fatalf("用户规则未恢复 HTTP=%d %s", w.Code, w.Body)
	}
	t.Logf("设备名和 %d 条发现页规则在空目录恢复，原始规则文件按字节相同", len(b.userRules()))
	// 自定义库读取额度必须覆盖原来允许上传的最大文件，不能被通用面板的 512 KiB 额度截断。
	save := append(raw, bytes.Repeat([]byte(" "), output.RuleSubsetMaxBytes-len(raw))...)
	rpWrite(t, userRulesPath(from), string(save))
	if len(download()) != len(save) {
		t.Fatal("1 MiB 自定义库导出不完整")
	}
}

func TestRulepackStorageUnknownStagingFiles(t *testing.T) {
	root, p := packFixture(t)
	stage := rpTxnDir(root)
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(stage, "user.json")
	rpWrite(t, unknown, "必须保留")
	if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err == nil {
		t.Fatal("事务目录含未知文件仍开始写入")
	}
	if string(packRead(t, unknown)) != "必须保留" {
		t.Fatal("未知文件被清理")
	}
}

// 让候选文件全部预写成功，第三个目标在真正 rename 时才失败。
// 前两项有旧件时必须恢复原件，新建时必须撤销，解除故障后同一个请求可以重试。
func TestRulepackStorageRollbackDuringPublish(t *testing.T) {
	for _, seeded := range []bool{false, true} {
		t.Run(fmt.Sprint(seeded), func(t *testing.T) {
			root, p := packFixture(t)
			dir := rpRulesDir(root)
			var prior [][]byte
			if seeded {
				if code, r := packPost(t, root, p); code != 200 || !r.OK {
					t.Fatal(code, r)
				}
				for _, path := range packPaths(root) {
					prior = append(prior, packRead(t, path))
				}
				p.DomainRules[0].Suffixes = []string{"newreader.example"}
				p.Fingerprints[0].JA4 = rpJA4Gen
				p.Startup[0].AppID = "newreader"
			}
			if err := os.Chmod(dir, 0500); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(dir, 0700)
			probe := filepath.Join(dir, ".permission-check")
			if err := os.WriteFile(probe, nil, 0600); err == nil {
				t.Skip("当前用户可绕过目录写权限")
			} else if !os.IsPermission(err) {
				t.Fatal(err)
			}
			rep, err := importRulepack(root, rpPackJSON(t, p), time.Now())
			if err == nil || !strings.Contains(err.Error(), "publish.domains") || rep.OK || rep.Added != (rulepackCounts{}) || rep.Merged != (rulepackCounts{}) || rep.Preview != nil {
				t.Fatalf("第三个目标失败时回执错误 err=%v rep=%+v", err, rep)
			}
			for i, path := range packPaths(root) {
				if seeded {
					if !bytes.Equal(packRead(t, path), prior[i]) {
						t.Fatalf("未恢复 %s", path)
					}
				} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("新建文件未撤销 %s", path)
				}
			}
			if _, err := os.Lstat(rpTxnDir(root)); !os.IsNotExist(err) {
				t.Fatal("回滚后仍有待处理日志")
			}
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if code, r := packPost(t, root, p); code != 200 || !r.OK || r.Added.Suffixes+r.Merged.Suffixes != 1 || r.Added.Fingerprints != 1 || r.Added.Startup != 1 {
				t.Fatal("重试未完整提交", code, r)
			}
		})
	}
}
