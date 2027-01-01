package engineversion

import (
	"os"
	"testing"
)

func TestResolve(t *testing.T) {
	const (
		custom    = "/custom/module.prop"
		runtime   = "/data/local/hnc/module.prop"
		installed = "/data/adb/modules/hotspot_net_ctl/module.prop"
		legacy    = "/data/adb/modules/hotspot_network_control/module.prop"
		active    = "version=v6.1\nversionCode=610"
		newer     = "version=v6.2\nversionCode=620"
		broken    = "version =v8\n #versionCode=90\n"
		repeated  = "version=\n version= v5 \r\nversion=v6\n versionCode= 05\r\nversionCode=6"
	)
	for _, tc := range []struct {
		name, dir, module, code string
		files                   map[string]string
		want                    Module
	}{
		{"注入完整", "", " v7 ", " 700 ", nil, Module{"v7", "700"}},
		{"只注入版本", "", "v7", "0", map[string]string{runtime: active}, Module{"v7", "610"}},
		{"只注入版本码", "", "dev", "700", map[string]string{runtime: active}, Module{"v6.1", "700"}},
		{"无文件", " ", " ", "", map[string]string{}, Module{"dev", "0"}},
		{"指定目录优先", " /custom/ ", "", "", map[string]string{custom: active, runtime: newer}, Module{"v6.1", "610"}},
		{"生效版本优先", "/custom", "dev", "0", map[string]string{runtime: active, installed: newer}, Module{"v6.1", "610"}},
		{"坏键与注释", "/data/local/hnc/", "", "", map[string]string{runtime: broken, installed: newer, legacy: active}, Module{"v6.2", "620"}},
		{"旧模块目录", "", "", "", map[string]string{legacy: active}, Module{"v6.1", "610"}},
		{"禁止拼接版本码", "", "", "", map[string]string{runtime: "version=v6", installed: newer}, Module{"v6", "0"}},
		{"禁止拼接版本", "", "", "", map[string]string{runtime: "versionCode=12", installed: newer}, Module{"dev", "12"}},
		{"同文件首个非空值", "", "", "", map[string]string{runtime: repeated}, Module{"v5", "05"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			read := func(path string, limit int64) ([]byte, error) {
				if tc.files == nil {
					t.Fatalf("完整构建仍读取 %q", path)
				}
				if seen[path] || limit != 64<<10 {
					t.Fatalf("重复读取或读取预算不符 %q，限额 %d", path, limit)
				}
				seen[path] = true
				body, ok := tc.files[path]
				if !ok {
					return nil, os.ErrNotExist
				}
				return []byte(body), nil
			}
			if got := Resolve(tc.dir, tc.module, tc.code, read); got != tc.want {
				t.Errorf("得到 %+v，期望 %+v", got, tc.want)
			}
		})
	}
}

func TestForEngine(t *testing.T) {
	for _, tc := range []struct{ input, name, display string }{
		{"v1", "v1", "eng-v1"},
		{"eng-v1", "v1", "eng-v1"},
		{"eng-eng-v1", "eng-v1", "eng-eng-v1"},
		{"eng-", "eng-", "eng-eng-"},
		{"other-v1", "other-v1", "eng-other-v1"},
	} {
		module, display := (Module{tc.input, "1"}).ForEngine("eng-")
		if module != (Module{tc.name, "1"}) || display != tc.display {
			t.Errorf("输入 %q，模块 %+v，显示值 %q，期望 %q 和 %q", tc.input, module, display, tc.name, tc.display)
		}
	}
}
