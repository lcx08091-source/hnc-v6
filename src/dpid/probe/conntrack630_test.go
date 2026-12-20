package probe

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConntrackFileReadability630(t *testing.T) {
	dir := t.TempDir()
	empty, full := filepath.Join(dir, "empty"), filepath.Join(dir, "sample")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.1 dst=192.0.2.2 sport=10001 dport=443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"", empty, full} {
		paths := []string{filepath.Join(dir, "missing"), dir}
		if want != "" {
			paths = append(paths, want)
		}
		if got := readableConntrackPath(paths); got != want {
			t.Errorf("仅打开成功的路径被当成可读，得到 %q，应为 %q", got, want)
		}
	}
}
