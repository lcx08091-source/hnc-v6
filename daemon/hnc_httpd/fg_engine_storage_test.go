package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFgEnginePreservesAmbiguousConfig(t *testing.T) {
	for _, raw := range []string{`{"custom":1,"custom":2}`, "{\"k\xff\":1}", `{"values":{"x":1,"x":2}}`} {
		dir := t.TempDir()
		p := fgExperimentPath(dir)
		writeFileT(t, p, raw)
		r := actionDPIFgEngine(dir, map[string]string{"engine": "classic"})
		got, err := os.ReadFile(p)
		if r.OK || err != nil || string(got) != raw {
			t.Errorf("切换引擎改写了损坏的配置 %q，实际 %q，错误 %v", raw, got, err)
		}
	}
}

func TestFgEngineFileReplacement(t *testing.T) {
	dir := t.TempDir()
	p := fgExperimentPath(dir)
	at := time.Unix(1800000000, 0)
	for _, step := range []struct{ raw, want string }{
		{`{"fg_engine":"classic"}`, "classic"},
		{`{"fg_engine":"hmm"    }`, "hmm"},
	} {
		tmp := filepath.Join(dir, "data", "new")
		writeFileT(t, tmp, step.raw)
		if err := os.Chtimes(tmp, at, at); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, p); err != nil {
			t.Fatal(err)
		}
		if got := fgEngineFor(dir); got != step.want {
			t.Errorf("同长度、同时间原子替换后引擎为 %q，应为 %q", got, step.want)
		}
	}
}

func TestFgEngineCompactConfig(t *testing.T) {
	dir := t.TempDir()
	p := fgExperimentPath(dir)
	raw := `{"fg_engine":"classic","extra":[` + strings.Repeat("0,", 12000) + `0]}`
	writeFileT(t, p, raw)
	if got := fgEngineFor(dir); got != fgEngineClass {
		t.Fatalf("原配置应为 classic，读到 %s", got)
	}
	if err := saveFgEngineConfig(dir, fgEngineHMM); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	var config struct {
		Extra []int `json:"extra"`
	}
	if err != nil || len(b) > 64<<10 || json.Unmarshal(b, &config) != nil || len(config.Extra) != 12001 || fgEngineFor(dir) != fgEngineHMM {
		t.Fatalf("修改后配置未完整保存，长度 %d，附加字段 %d 项，错误 %v", len(b), len(config.Extra), err)
	}
}
