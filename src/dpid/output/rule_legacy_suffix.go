package output

import (
	"net"
	"strings"
)

// 旧应用目录把 suffixes 中的 *.域名 解释为含根域的后缀。只兼容这个明确的
// 旧写法，既不识别中段通配符，也不修改调用方的切片或精确匹配器。
func legacyRuleSuffixes(in []string) []string {
	var out []string
	for i, s := range in {
		base, found := strings.CutPrefix(strings.TrimSpace(s), "*.")
		if !found {
			continue
		}
		base = normalizeName(base)
		if base == "" || !strings.Contains(base, ".") || strings.HasPrefix(base, ".") || strings.Contains(base, "..") || strings.Contains(base, ":") || net.ParseIP(base) != nil {
			continue
		}
		if out == nil {
			out = append([]string(nil), in...)
		}
		out[i] = base
	}
	if out == nil {
		return in
	}
	return out
}
