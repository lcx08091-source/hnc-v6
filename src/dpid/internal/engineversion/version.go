// Package engineversion 解析 dpid 和 watchdog 的运行版本。
package engineversion

import (
	"cmp"
	"path/filepath"
	"strings"
)

// Module 保留同一次解析得到的模块版本与版本码。
type Module struct {
	Name string
	Code string
}

// ReadFile 由各进程提供，保留各自对硬链接和读取期间文件变更的检查。
type ReadFile func(path string, limit int64) ([]byte, error)

// Resolve 只从同一份 module.prop 补齐构建时未注入的字段。
func Resolve(dir, module, code string, read ReadFile) Module {
	module = cmp.Or(strings.TrimSpace(module), "dev")
	code = cmp.Or(strings.TrimSpace(code), "0")
	if module == "dev" || code == "0" {
		fileModule, fileCode := readModuleProp(dir, read)
		if module == "dev" && fileModule != "" {
			module = fileModule
		}
		if code == "0" && fileCode != "" {
			code = fileCode
		}
	}
	return Module{Name: module, Code: code}
}

// ForEngine 返回模块版本和命令行、启动日志共用的显示值。
// 兼容已经带引擎前缀的旧版本，只去掉一层，不把仅有前缀的版本清空。
func (m Module) ForEngine(prefix string) (Module, string) {
	if trimmed, ok := strings.CutPrefix(m.Name, prefix); ok && trimmed != "" {
		m.Name = trimmed
	}
	return m, prefix + m.Name
}

func readModuleProp(dir string, read ReadFile) (string, string) {
	// 指定目录和生效副本优先，安装目录可能已更新或仍使用旧模块名。
	dirs := [...]string{
		strings.TrimSpace(dir),
		"/data/local/hnc",
		"/data/adb/modules/hotspot_net_ctl",
		"/data/adb/modules/hotspot_network_control",
	}
	seen := make(map[string]bool, len(dirs))
	for _, base := range dirs {
		if base == "" {
			continue
		}
		path := filepath.Join(base, "module.prop")
		if seen[path] {
			continue
		}
		seen[path] = true
		body, err := read(path, 64<<10)
		if err != nil {
			continue
		}
		var module, code string
		for raw := range strings.SplitSeq(string(body), "\n") {
			line := strings.TrimSpace(raw)
			if v, ok := strings.CutPrefix(line, "version="); ok && module == "" {
				module = strings.TrimSpace(v)
			} else if c, ok := strings.CutPrefix(line, "versionCode="); ok && code == "" {
				code = strings.TrimSpace(c)
			}
		}
		if module != "" || code != "" {
			return module, code
		}
	}
	return "", ""
}
