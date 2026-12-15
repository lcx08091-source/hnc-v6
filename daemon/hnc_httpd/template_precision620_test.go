package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// 使用真实模板写入脚本和读取接口，只读写临时目录。
func TestTemplateDelayPrecision620(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"bin", "data", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"json_set.sh", "hnc_json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
		if err != nil {
			t.Fatal(err)
		}
		writeStub(t, dir, name, string(data))
	}
	s := newServer(dir)
	save := func(p map[string]string) actionResp {
		return dispatchAction(s, "template_set", p, true)
	}
	mustOK(t, save(map[string]string{"name": "existing", "down_mbps": "1.125"}), "省略弱网字段")
	mustOK(t, save(map[string]string{
		"name": "precise", "delay_ms": "10000.0", "jitter_ms": "5000", "loss_pct": "0.001",
	}), "整毫秒上限和小数丢包率")
	for _, bad := range []struct{ key, value string }{
		{"delay_ms", "101.5"}, {"jitter_ms", "0.5"}, {"delay_ms", "1.00000000000000001"},
		{"delay_ms", "10001"}, {"jitter_ms", "5001"},
	} {
		r := save(map[string]string{"name": "existing", bad.key: bad.value})
		if r.OK || r.Error != "bad params" {
			t.Errorf("accepted %s=%s: %+v", bad.key, bad.value, r)
		}
	}
	w := httptest.NewRecorder()
	s.apiTemplates(w, httptest.NewRequest("GET", "/api/templates", nil))
	var templates map[string]map[string]json.Number
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &templates) != nil {
		t.Fatalf("read templates: HTTP %d %s", w.Code, w.Body.String())
	}
	for name, want := range map[string]delayTarget{"existing": {}, "precise": {delay: 10000, jitter: 5000, loss: 0.001}} {
		fields := templates[name]
		got, err := parseDelayTarget(fields["delay_ms"].String(), fields["jitter_ms"].String(), fields["loss_pct"].String())
		if err != nil || got != want {
			t.Errorf("cannot apply %s: got %+v want %+v err=%v", name, got, want, err)
		}
	}
	if templates["existing"]["down_mbps"] != "1.125" {
		t.Error("invalid edit overwrote saved template")
	}
}
