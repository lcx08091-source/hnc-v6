package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 测试进程只执行临时脚本，不调用真实系统清理。
func TestCleanupRequiresReadback(t *testing.T) {
	for _, tt := range []struct {
		name, result string
		verified     bool
	}{
		{"legacy-generic", "echo 'HNC: all resources released'", false},
		{"substring", "echo 'WARN HNC_CLEANUP=verified'", false},
		{"failed", "echo HNC_CLEANUP=verified; exit 4", false},
		{"missing", "exit 0", false},
		{"verified", "echo HNC_CLEANUP=verified", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "bin", "cleanup.sh"), []byte("[ \"$1\" = rules ] || exit 5\n"+tt.result+"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			got := actionCleanupRules(dir)
			if got.OK != tt.verified || tt.verified && (got.Status != actionStatusVerified || got.Steps["cleanup"] != actionStepVerified) ||
				!tt.verified && (got.Error == "" || got.Status != actionStatusPartial || got.Steps["cleanup"] != actionStepFailed) {
				t.Fatalf("cleanup outcome: %+v", got)
			}
		})
	}
}
