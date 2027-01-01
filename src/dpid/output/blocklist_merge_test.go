package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMergeAutoExpandBlocklist(t *testing.T) {
	const base = "../../../data/auto_expand_blocklist.json"
	raw, err := os.ReadFile(base)
	var shipped blocklistData
	if err != nil || json.Unmarshal(raw, &shipped) != nil || len(shipped.BlockedApex) == 0 {
		t.Fatal("出厂清单无效", err)
	}
	for _, shape := range []string{"first", "single", "pretty", "extra", "damaged", "null", "duplicate", "wrong_array"} {
		t.Run(shape, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "etc", "auto_expand_blocklist.json")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			user := []string{"personal.example", "previous.example"}
			obj := map[string]any{"blocked_apex": append(user, "PREVIOUS.example"), "_comment": "用户备注"}
			if shape == "extra" {
				obj["other_values"] = []string{"keep"}
				obj["future"] = map[string]any{"id": int64(999999999999999999)}
			}
			body, _ := json.Marshal(obj)
			switch shape {
			case "pretty":
				body, _ = json.MarshalIndent(obj, "", "  ")
			case "damaged":
				body = body[:len(body)-1]
			case "null":
				body = []byte(`{"blocked_apex":null}`)
			case "duplicate":
				body = []byte(`{"blocked_apex":["a.test"],"blocked_apex":[]}`)
			case "wrong_array":
				body = []byte(`{"other":["personal.example"]}`)
			}
			if shape != "first" {
				if err := os.WriteFile(path, body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			wrote, err := MergeAutoExpandBlocklist(path, []string{base}, "")
			b, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			switch shape {
			case "damaged", "null", "duplicate", "wrong_array":
				if err == nil || wrote || !bytes.Equal(body, b) {
					t.Fatalf("无效清单被覆盖 %s", b)
				}
				return
			}
			if err != nil || !wrote {
				t.Fatal(wrote, err)
			}
			var result struct {
				Blocked []string `json:"blocked_apex"`
				Other   []string `json:"other_values"`
				Comment string   `json:"_comment"`
			}
			if err := json.Unmarshal(b, &result); err != nil {
				t.Fatal(err)
			}
			expected := shipped.BlockedApex
			if shape != "first" {
				expected = append(user, expected...)
				if result.Comment != "用户备注" {
					t.Fatal(result.Comment)
				}
			}
			if !slices.Equal(result.Blocked, expected) {
				t.Fatal(result.Blocked)
			}
			if shape == "extra" && (!slices.Equal(result.Other, []string{"keep"}) || !bytes.Contains(b, []byte("999999999999999999"))) {
				t.Fatal("未知字段丢失或被改变")
			}
			if changed, err := MergeAutoExpandBlocklist(path, []string{base}, ""); err != nil || changed {
				t.Fatalf("重复执行仍然改写 %v %v", changed, err)
			}
			if changed, err := MergeAutoExpandBlocklist(path, []string{base}, "another.example"); err != nil || !changed {
				t.Fatal(changed, err)
			}
			b, _ = os.ReadFile(path)
			if json.Unmarshal(b, &result) != nil || !slices.Equal(result.Blocked, append(expected, "another.example")) {
				t.Fatal(result.Blocked)
			}
		})
	}
}
