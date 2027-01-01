package output

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"hnc.io/dpid/runfs"
)

func parseBlocklist(data []byte) (map[string]json.RawMessage, []string, error) {
	var doc map[string]json.RawMessage
	var items []string
	if !jsontext.Value(data).IsValid() || json.Unmarshal(data, &doc) != nil ||
		json.Unmarshal(doc["blocked_apex"], &items) != nil || items == nil {
		return nil, nil, errors.New("需要含 blocked_apex 字符串数组的 JSON 对象")
	}
	for _, item := range items {
		if strings.TrimSpace(item) == "" {
			return nil, nil, errors.New("拒绝清单存在空项")
		}
	}
	return doc, items, nil
}

// MergeAutoExpandBlocklist 用于开机合并和手工拒绝。只替换目标字段，保留用户添加的其他字段。
func MergeAutoExpandBlocklist(path string, sources []string, apex string) (bool, error) {
	release, err := LockRuleDirectory(filepath.Join(filepath.Dir(path), "dpi_rules.d"))
	if err != nil {
		return false, err
	}
	defer release()
	var doc map[string]json.RawMessage
	var original []string
	var combined []string
	seen := map[string]bool{}
	add := func(items []string) {
		for _, v := range items {
			v = strings.ToLower(strings.TrimSpace(v))
			if !seen[v] {
				seen[v] = true
				combined = append(combined, v)
			}
		}
	}
	before, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	inputs := append([]string{path}, sources...)
	for i, src := range inputs {
		raw, err := readBoundedRule(src, 1<<20)
		if os.IsNotExist(err) && (i == 0 && before == nil || i != 0 && apex != "") {
			continue
		}
		if err != nil {
			return false, err
		}
		obj, items, err := parseBlocklist(raw)
		if err != nil {
			return false, fmt.Errorf("%s: %w", src, err)
		}
		if i == 0 {
			original = items
		}
		if doc == nil {
			doc = obj
		}
		add(items)
	}
	if apex != "" {
		add([]string{apex})
	}
	if before != nil && slices.Equal(original, combined) {
		return false, nil
	}
	if doc == nil {
		doc = make(map[string]json.RawMessage)
	}
	if combined == nil {
		combined = []string{}
	}
	data, err := json.Marshal(combined)
	if err != nil {
		return false, err
	}
	doc["blocked_apex"] = data
	raw, err := json.Marshal(doc)
	if err != nil || len(raw) > 1<<20 {
		return false, errors.New("合并后的拒绝清单无法保存或超过 1 MiB")
	}
	if _, items, err := parseBlocklist(raw); err != nil || !slices.Equal(items, combined) {
		return false, errors.New("合并后拒绝清单与原有项、出厂项并集不一致")
	}
	if _, err := runfs.PublishSnapshot(path, raw, 0644, before); err != nil {
		return false, err
	}
	return true, nil
}
