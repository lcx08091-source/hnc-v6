package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// 只收录真实分派。dispatchActionAt 前面的权限检查也有 switch action，
// 其中出现的名字不能证明后面的分派仍在。
func webUIDispatchActions(t *testing.T, source any) map[string]bool {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "action.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "dispatchActionAt" || fn.Recv != nil {
			continue
		}
		for _, stmt := range fn.Body.List {
			sw, ok := stmt.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			tag, ok := sw.Tag.(*ast.Ident)
			if !ok || tag.Name != "action" {
				continue
			}
			actions := make(map[string]bool)
			hasDefault := false
			for _, item := range sw.Body.List {
				clause := item.(*ast.CaseClause)
				if clause.List == nil {
					hasDefault = true
				}
				for _, expr := range clause.List {
					lit, ok := expr.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatal("无法解析动作分支", expr)
					}
					name, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					actions[name] = true
				}
			}
			if hasDefault {
				return actions
			}
		}
	}
	t.Fatal("未找到 dispatchActionAt 的动作分派")
	return nil
}

func TestWebUIDispatchIgnoresGuard(t *testing.T) {
	names := webUIDispatchActions(t, `package main
func dispatchActionAt(action string) {
	switch action { case "old", "one": }
	switch action { case "one", "two": default: }
}
func other(action string) { switch action { case "old": default: } }`)
	if names["old"] || !names["one"] || !names["two"] {
		t.Fatalf("动作分派识别错误 %v", names)
	}
}

func TestWebUIRegisteredAPIs(t *testing.T) {
	node := os.Getenv("HNC_WEBUI_NODE")
	if node == "" {
		var err error
		node, err = exec.LookPath("node")
		if err != nil {
			t.Skip("需用 Node 解析页面，./test/unit/test_webui_v6.sh 会强制检查")
		}
	}
	var frontend struct {
		Actions []string
		Paths   []string
	}
	cmd := exec.Command(node, "--expose-internals", "../../tools/webui/check-api.cjs", "../../webroot")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &frontend); err != nil {
		t.Fatal(err)
	}
	t.Logf("WebUI 共 %d 个动作、%d 条请求路径", len(frontend.Actions), len(frontend.Paths))
	if len(frontend.Actions) < 103 || len(frontend.Paths) < 96 {
		t.Error("页面接口少于基线，请检查来源脚本、参数转发和接口清单")
	}
	actions := webUIDispatchActions(t, nil)
	for _, action := range frontend.Actions {
		if !actions[action] {
			t.Errorf("dispatchActionAt 缺少动作 %q", action)
		}
	}

	// 使用启动时的同一张路由表。只查询匹配规则，不启动服务，也不调用处理函数。
	mux := newServer(t.TempDir()).routes()
	for _, path := range frontend.Paths {
		_, pattern := mux.Handler(httptest.NewRequest(http.MethodGet, path, nil))
		if pattern != path {
			t.Errorf("缺少路由 %q，实际匹配 %q", path, pattern)
		}
	}
}
