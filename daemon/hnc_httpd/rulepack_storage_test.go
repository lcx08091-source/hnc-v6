package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func packFixture(t *testing.T) (string, rulepack) {
	t.Helper()
	root := t.TempDir()
	rpFactory(t, root)
	p := rpBase()
	p.DomainRules = []rulepackDomain{{ID: "book", App: "阅读", Category: "game", Suffixes: []string{"books.example"}}}
	p.Fingerprints = []rulepackFP{{JA4: rpJA4Good, Port: "443", AppID: "book", App: "阅读", Category: "game", Purity: 1, Support: 100}}
	p.Startup = []startupPackEntry{{AppID: "book", App: "阅读", Category: "game", Starts: 10, Tokens: []startupPackTok{{T: "open.books.example", F: 1}, {T: "read.books.example", F: .9}}}}
	return root, p
}

func packPost(t *testing.T, root string, p rulepack) (int, rulepackReport) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"pack": string(rpPackJSON(t, p))})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/dpi_rulepack", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-HNC-CSRF", "1")
	w := httptest.NewRecorder()
	newServer(root).apiDPIRulepack(w, r)
	var reply struct {
		rulepackReport
		Report rulepackReport
		Error  string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusOK {
		if reply.Error == "" {
			t.Fatal("失败时必须说明原因")
		}
		return w.Code, reply.Report
	}
	return w.Code, reply.rulepackReport
}

func packRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func packPaths(root string) []string {
	return []string{filepath.Join(rpRulesDir(root), rulepackImportedFile), fpImportedPath(root), startupImportedPath(root)}
}

func TestRulepackStorageReadErrors(t *testing.T) {
	for i, name := range []string{"domains", "fp", "startup"} {
		for _, failure := range []string{"directory", "truncated", "null", "missing_array", "unreadable", "too_large"} {
			t.Run(name+"/"+failure, func(t *testing.T) {
				root, p := packFixture(t)
				paths := packPaths(root)
				path := paths[i]
				body := []byte("{")
				switch failure {
				case "directory":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				case "null":
					body = []byte("null")
				case "missing_array":
					body = []byte("{}")
				case "too_large", "unreadable":
					if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err != nil {
						t.Fatal(err)
					}
					body = packRead(t, path)
					if failure == "too_large" {
						body = append(body, bytes.Repeat([]byte(" "), (4<<20)+1-len(body))...)
					}
					p.DomainRules[0].Suffixes = append(p.DomainRules[0].Suffixes, "another.example")
					p.Fingerprints[0].JA4 = rpJA4Gen
					p.Startup[0].AppID = "another"
					for j, other := range paths {
						if j != i {
							if err := os.Remove(other); err != nil {
								t.Fatal(err)
							}
						}
					}
				}
				if failure != "directory" {
					rpWrite(t, path, string(body))
				}
				if failure == "unreadable" {
					if err := os.Chmod(path, 0); err != nil {
						t.Fatal(err)
					}
					if _, err := os.ReadFile(path); !os.IsPermission(err) {
						t.Skip("当前用户可以绕过只读权限")
					}
				}
				code, rep := packPost(t, root, p)
				if failure == "unreadable" {
					_ = os.Chmod(path, 0600)
				}
				if code == 200 || rep.OK || rep.Added != (rulepackCounts{}) || rep.Merged != (rulepackCounts{}) {
					t.Fatalf("错误回执 HTTP=%d 报告=%+v", code, rep)
				}
				if failure != "directory" && !bytes.Equal(body, packRead(t, path)) {
					t.Fatal("损坏原始文件")
				}
				for j, other := range paths {
					if j != i {
						if _, err := os.Lstat(other); !os.IsNotExist(err) {
							t.Fatalf("其他分包被部分提交 %s", other)
						}
					}
				}
				if failure == "unreadable" {
					if code, rep := packPost(t, root, p); code != 200 || !rep.OK {
						t.Fatalf("权限恢复后仍不能重试 %+v", rep)
					}
					if !bytes.Contains(packRead(t, path), []byte([]string{"books.example", rpJA4Good, "open.books.example"}[i])) {
						t.Fatal("重试后原件丢失")
					}
				}
			})
		}
	}
}

func TestRulepackStorageDomainEdges(t *testing.T) {
	for _, limit := range []int{1 << 20, 2 << 20} {
		for _, delta := range []int{-1, 0, 1} {
			n := limit + delta
			t.Run(fmt.Sprint(n), func(t *testing.T) {
				root, p := packFixture(t)
				path := packPaths(root)[0]
				if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err != nil {
					t.Fatal(err)
				}
				raw := packRead(t, path)
				raw = append(raw, bytes.Repeat([]byte(" "), n-len(raw))...)
				rpWrite(t, path, string(raw))
				p.DomainRules[0].Suffixes = []string{"next.example"}
				code, rep := packPost(t, root, p)
				if n > 1<<20 {
					if code == 200 || !bytes.Equal(packRead(t, path), raw) {
						t.Fatalf("旧库越界时写入 %d 字节", n)
					}
					return
				}
				if code != 200 || rep.Merged.Suffixes != 1 || output.CheckRuleFile(path) != nil {
					t.Fatalf("边界上应可合并 %+v", rep)
				}
				if code, rep = packPost(t, root, p); code != 200 || rep.Unchanged.Suffixes != 1 {
					t.Fatalf("重试改变内容 %+v", rep)
				}
				if got := rulepackSummary(root, time.Now())["imported"].(rulepackCounts); got.Suffixes != 2 {
					t.Fatalf("重读摘要 %+v", got)
				}
			})
		}
	}
}

func TestRulepackStorageMergedLimit(t *testing.T) {
	root, p := packFixture(t)
	path := packPaths(root)[0]
	put := func(prefix string) (int, rulepackReport) {
		p.DomainRules[0].Suffixes = nil
		for i := 0; i < 4000; i++ {
			p.DomainRules[0].Suffixes = append(p.DomainRules[0].Suffixes, fmt.Sprintf("%s%d.%s.%s.%s.test", prefix, i, strings.Repeat("b", 60), strings.Repeat("c", 60), strings.Repeat("d", 60)))
		}
		return packPost(t, root, p)
	}
	if code, r := put("first"); code != 200 || r.Added.Suffixes != 4000 {
		t.Fatal(code, r)
	}
	original := packRead(t, path)
	if code, r := put("later"); code == 200 || r.Merged.Suffixes != 0 || !bytes.Equal(packRead(t, path), original) {
		t.Fatalf("合并越界仍替换有效库 HTTP=%d %+v", code, r)
	}
	p.DomainRules[0].Suffixes = []string{"short.example"}
	if code, r := packPost(t, root, p); code != 200 || r.Merged.Suffixes != 1 {
		t.Fatal(code, r)
	}
	if err := output.CheckRuleFile(path); err != nil {
		t.Fatal(err)
	}
}

func TestRulepackStorageIdentity(t *testing.T) {
	for _, n := range []int{59, 60, 61, 64} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			root, p := packFixture(t)
			p.DomainRules = nil
			for i, last := range []string{"a", "b"} {
				p.DomainRules = append(p.DomainRules, rulepackDomain{ID: strings.Repeat("r", n-1) + last, App: "阅读" + last, Category: "auto_identified", Suffixes: []string{fmt.Sprintf("book%d.example", i)}})
			}
			if c, r := packPost(t, root, p); c != 200 || r.Added.DomainRules != 2 || r.Merged.DomainRules != 0 {
				t.Fatal(c, r)
			}
			if c, r := packPost(t, root, p); c != 200 || r.Unchanged.DomainRules != 2 {
				t.Fatal(c, r)
			}
			found := map[string]string{}
			for _, app := range loadAppCatalog(root).apps {
				for _, s := range app.Suffixes {
					found[s] = app.Name
				}
			}
			out := buildRulepack(root, "", true, "", time.Now())
			ids := map[string]bool{}
			for _, d := range out.DomainRules {
				ids[d.ID] = true
			}
			for _, d := range p.DomainRules {
				if !ids[d.ID] || found[d.Suffixes[0]] != d.App {
					t.Fatalf("原始标识或分类丢失 %+v %+v", ids, found)
				}
			}
		})
	}
}

func TestRulepackStorageExportLimit(t *testing.T) {
	for _, n := range []int{4999, 5000, 5001} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			root, p := packFixture(t)
			for j := 0; j < 2; j++ {
				p.DomainRules[0].Suffixes = nil
				for i := j; i < n; i += 2 {
					p.DomainRules[0].Suffixes = append(p.DomainRules[0].Suffixes, fmt.Sprintf("n%d.study.test", i))
				}
				if c, r := packPost(t, root, p); c != 200 {
					t.Fatal(c, r)
				}
			}
			resp := actionDPIRulepackExport(newServer(root), map[string]string{"include_imported": "1"})
			if n > 5000 {
				if resp.OK || !strings.Contains(resp.Detail+resp.Error, "5000") {
					t.Fatal(resp)
				}
				if files, _ := os.ReadDir(filepath.Join(root, "exports")); len(files) != 0 {
					t.Fatal("导出留下不可回导的文件")
				}
				return
			}
			var info struct{ Name string }
			if !resp.OK || json.Unmarshal([]byte(resp.Detail), &info) != nil {
				t.Fatal(resp)
			}
			to, _ := packFixture(t)
			received, err := importRulepack(to, packRead(t, filepath.Join(root, "exports", info.Name)), time.Now())
			if err != nil || received.Added.Suffixes != n {
				t.Fatal(err, received)
			}
		})
	}
}

func TestRulepackStorageDiscoverLimit(t *testing.T) {
	for _, n := range []int{58, 59, 60, 65} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			root, _ := packFixture(t)
			path := userRulesPath(root)
			old := []string{"books.example"}
			for i := 1; i < n; i++ {
				old = append(old, fmt.Sprintf("study%d.example", i))
			}
			raw, _ := json.Marshal(map[string]any{"rules": []rulepackDomain{{ID: "user_books_example", App: "阅读", Category: "video", Suffixes: old}}})
			rpWrite(t, path, string(raw))
			resp := actionDiscoverConfirm(newServer(root), map[string]string{"id": "group", "name": "阅读", "category": "video", "suffixes": "books.example,pages.example"})
			done := readIDList(filepath.Join(root, "run", "discover_confirmed.json"))["group"]
			if n >= 60 {
				if done || resp.OK || !bytes.Equal(packRead(t, path), raw) || !strings.Contains(resp.Detail, "未保存 1") {
					t.Fatalf("超限确认或丢失旧项 %+v", resp)
				}
				return
			}
			got, ok := rpReadRuleFile(path)
			if !resp.OK || !done || !ok || len(got[0].Suffixes) != n+1 || !strings.Contains(resp.Detail, "新增 1") || !strings.Contains(resp.Detail, "重复 1") {
				t.Fatalf("成功确认计数不符 %+v", resp)
			}
		})
	}
}

func TestRulepackStorageLongNote(t *testing.T) {
	root, p := packFixture(t)
	p.DomainRules = nil
	p.Note = strings.Repeat("个人笔记", 15)
	for i := 0; i < 4958; i++ {
		p.DomainRules = append(p.DomainRules, rulepackDomain{ID: fmt.Sprintf("book_%04d", i), App: fmt.Sprintf("个人图书馆移动阅读与记录分区%04d", i), Category: "game", Suffixes: []string{fmt.Sprintf("s%04d.readers.study.example.test", i)}, Source: "user_custom"})
	}
	code, first := packPost(t, root, p)
	if code != 200 || first.Added.Suffixes != len(p.DomainRules) {
		t.Fatal(code, first.Added)
	}
	path := packPaths(root)[0]
	if err := output.CheckRuleFile(path); err != nil {
		t.Fatal(err)
	}
	save := packRead(t, path)
	if !bytes.Contains(save, []byte(p.Note)) {
		t.Fatal("备注丢失")
	}
	p.Note = "追加"
	p.DomainRules = []rulepackDomain{{ID: "later", App: "新阅读", Category: "game", Suffixes: []string{"notes.example.test"}}}
	code, rep := packPost(t, root, p)
	if code != 200 || rep.Added.Suffixes != 1 {
		t.Fatal(code, rep.Added)
	}
	var got rpImportedDomainFile
	if err := rpReadPart(path, output.RuleSubsetMaxBytes, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Rules) != 4959 || got.Rules[0].Source != first.Source || got.Rules[4957].Source != first.Source || got.Rules[4958].Source != rep.Source {
		t.Fatal("重读后来源或规则数不符", len(got.Rules))
	}
	if code, r := packPost(t, root, p); code != 200 || r.Unchanged.Suffixes != 1 {
		t.Fatal(code, r.Unchanged)
	}
	if summary := rulepackSummary(root, time.Now())["imported"].(rulepackCounts); summary.Suffixes != 4959 {
		t.Fatal(summary)
	}
	t.Logf("4958 条，60 汉字备注，落盘 %d B，追加后 %d 条", len(save), len(got.Rules))
}

func TestRulepackStorageFingerprintEdges(t *testing.T) {
	for _, key := range []string{"fingerprints", "startup"} {
		for _, delta := range []int{-1, 0, 1} {
			t.Run(fmt.Sprintf("%s/%+d", key, delta), func(t *testing.T) {
				root, p := packFixture(t)
				path := rpTargets(root)[key]
				if _, err := importRulepack(root, rpPackJSON(t, p), time.Now()); err != nil {
					t.Fatal(err)
				}
				raw := packRead(t, path)
				raw = append(raw, bytes.Repeat([]byte(" "), (4<<20)+delta-len(raw))...)
				rpWrite(t, path, string(raw))
				p.Fingerprints[0].JA4 = rpJA4Gen
				p.Startup[0].AppID = "another"
				c, r := packPost(t, root, p)
				if delta > 0 {
					if c == 200 || !bytes.Equal(raw, packRead(t, path)) || r.Added != (rulepackCounts{}) {
						t.Fatalf("越界覆盖原件 HTTP=%d", c)
					}
				} else if c != 200 || len(rpReadImportedFP(root)) != 2 || len(rpReadImportedStartup(root)) != 2 {
					t.Fatalf("容量内未保留原件 HTTP=%d", c)
				}
			})
		}
	}
}

func TestRulepackStorageExportLongIdentifiers(t *testing.T) {
	root, _ := packFixture(t)
	var rows []impRule
	for i := 0; i < 4200; i++ {
		rows = append(rows, impRule{ID: fmt.Sprintf("%s%04d", strings.Repeat("x", 60), i), App: "家庭图书馆移动阅读", Category: "game", Suffixes: []string{fmt.Sprintf("lookup-%04d.study.example", i)}})
	}
	raw, err := json.Marshal(rpImportedDomainFile{Rules: rows})
	if err != nil || len(raw) > output.RuleSubsetMaxBytes {
		t.Fatal("测试用源文件超限", err)
	}
	rpWrite(t, userRulesPath(root), string(raw))
	pack := buildRulepack(root, "", false, "", time.Now())
	transfer, err := json.Marshal(pack)
	if err != nil || len(transfer) > rulepackMaxBody || len(pack.DomainRules) != len(rows) {
		t.Fatal("测试用分享包不符合传输条件", err)
	}
	reply := actionDPIRulepackExport(newServer(root), nil)
	if reply.OK || !strings.Contains(reply.Error, "1 MiB") {
		t.Fatal("生成了空库也无法接收的包", reply)
	}
	t.Logf("源文件 %d B，传输体 %d B，%s", len(raw), len(transfer), reply.Error)
}
