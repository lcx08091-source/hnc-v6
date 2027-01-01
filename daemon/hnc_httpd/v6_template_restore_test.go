package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestBackupTemplateEscapedKeys(t *testing.T) {
	s, mux := newRestoreTarget(t)
	for _, name := range []string{"hnc_json", "json_guard.sh", "json_set.sh"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(s.hncDir, "bin", name), string(raw))
	}
	edit := func(action, name string, rate int) int {
		req := actionReq{Action: action, Params: map[string]string{"name": name, "down_mbps": strconv.Itoa(rate)}}
		return doV6JSONReq(t, mux, "POST", "/api/action", restoreJSON(t, req)).Code
	}
	read := func(t *testing.T) map[string]map[string]float64 {
		w := doV6JSONReq(t, mux, "GET", "/api/templates", "")
		var templates map[string]map[string]float64
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &templates) != nil {
			t.Fatalf("模板列表返回 %d %s", w.Code, w.Body.String())
		}
		return templates
	}
	tplPath := filepath.Join(s.hncDir, "data/templates.json")
	for _, name := range []string{"A&B", "A<B", "A>B", "普通", "A\u2028B"} {
		t.Run(name, func(t *testing.T) {
			const other = "Au0026B"
			writeFileT(t, tplPath, "{}")
			if edit("template_set", name, 6) != 200 || edit("template_set", other, 8) != 200 {
				t.Fatal("创建模板失败")
			}
			bundle := policyBundle(t, s.hncDir)
			if w := doV6JSONReq(t, mux, "POST", "/api/backup", restoreJSON(t, bundle)); w.Code != 200 {
				t.Fatalf("整机恢复 %d %s", w.Code, w.Body.String())
			}
			if edit("template_del", other, 0) != 200 {
				t.Fatal("删除相似名称失败")
			}
			if after := read(t); len(after) != 1 || after[name]["down_mbps"] != 6 {
				t.Fatalf("误删其他模板 %v", after)
			}
			if edit("template_set", other, 12) != 200 || edit("template_set", name, 9) != 200 {
				t.Fatal("同名覆盖失败")
			}
			if after := read(t); len(after) != 2 || after[name]["down_mbps"] != 9 || after[other]["down_mbps"] != 12 {
				t.Fatalf("更新目标不正确 %v", after)
			}
			if edit("template_del", name, 0) != 200 {
				t.Fatal("删除失败")
			}
			if after := read(t); len(after) != 1 || after[other]["down_mbps"] != 12 {
				t.Fatalf("目标仍存在或其他项被改写 %v", after)
			}
			if edit("template_set", name, 10) != 200 {
				t.Fatal("再次保存失败")
			}
			if after := read(t); len(after) != 2 || after[name]["down_mbps"] != 10 || after[other]["down_mbps"] != 12 {
				t.Fatalf("再次保存出错 %v", after)
			}
			if export := doV6JSONReq(t, mux, "GET", "/api/backup", ""); export.Code != http.StatusOK {
				t.Errorf("再次备份失败 %d %s", export.Code, export.Body.String())
			}
		})
	}
	const duplicate = `{"A\u0026B":{},"A&B":{}}`
	for _, action := range []string{"template_set", "template_del"} {
		writeFileT(t, tplPath, duplicate)
		if edit(action, "A&B", 3) == 200 || filterRead(t, tplPath) != duplicate {
			t.Errorf("重复模板键未保留原件 %s", action)
		}
	}
}
