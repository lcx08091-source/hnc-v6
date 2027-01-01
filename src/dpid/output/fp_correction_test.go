package output

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

func TestDPICompiledCorrectionScope(t *testing.T) {
	path := compiledTestFixture(t)
	const manual = "t13d1516h2_cccccccccccc_dddddddddddd"
	const qtp = "qtp1_111111111111"
	entries := map[string]CompiledSPLTRule{
		manual:                       {AppID: "corrected", Category: "video", JA4: manual, Conf: 0.9},
		compiledTestJA4 + "|":        {AppID: "empty", Category: "video", JA4: compiledTestJA4, Port: "443", Conf: 0.9},
		compiledTestJA4 + "||" + qtp: {AppID: "qtp", Category: "video", JA4: compiledTestJA4, Port: "443", Conf: 0.9},
	}
	b, err := json.Marshal(CompiledFPBundle{Version: 1, ExactFP: entries})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}
	BumpCompiledFPGen()
	for _, tc := range []struct{ ja4, alpn, qtp, want string }{
		{manual, "h2", "", "corrected"}, {manual, "", "", "corrected"},
		{compiledTestJA4, "", "", "empty"}, {compiledTestJA4, "", qtp, "qtp"},
		{compiledTestJA4, "h2", "", ""}, {compiledTestJA4, "h2", qtp, ""},
	} {
		r, ok := MatchCompiledEncrypted(tc.ja4, tc.alpn, tc.qtp, "", nil, "", 0)
		if ok != (tc.want != "") || r.AppID != tc.want {
			t.Errorf("指纹匹配范围改变，期望 %+v，实际 %+v", tc, r)
		}
	}
}

func TestDPICompiledCorrectionAtomicRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := compiledTestFixture(t)
		match := func(want string) {
			t.Helper()
			r, ok := MatchCompiledEncrypted(compiledTestJA4, "", "", "", nil, "", 0)
			if !ok || r.AppID != want {
				t.Fatalf("期望 %s，匹配 %s", want, r.AppID)
			}
		}
		match("app_fp")
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tmp := path + ".new"
		if err := os.WriteFile(tmp, bytes.Replace(body, []byte("app_fp"), []byte("new_fp"), 1), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(tmp, before.ModTime(), before.ModTime()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Second)
		match("new_fp")
	})
}
