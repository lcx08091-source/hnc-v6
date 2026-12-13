package clockhwm

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestSane(t *testing.T) {
	cases := []struct {
		now, hwm int64
		want     bool
	}{
		{MinUnix, 0, true},                              // 恰好 2025-01-01T00:00:00Z
		{MinUnix - 1, 0, false},                         // 2024 年
		{1700000000, 0, false},                          // 2023
		{MinUnix + 86400, 0, true},                      // 无高水位
		{MinUnix + 86400, MinUnix + 86400, true},        // 恰等于高水位
		{MinUnix + 86400 - 600, MinUnix + 86400, true},  // 落后高水位恰 600s
		{MinUnix + 86400 - 601, MinUnix + 86400, false}, // 落后 601s
		{MinUnix + 86400, -5, true},                     // 负/零高水位视为无
		{MinUnix + 86400, 1, true},                      // hwm=1 无意义
	}
	for _, c := range cases {
		if got := Sane(c.now, c.hwm); got != c.want {
			t.Errorf("Sane(%d, %d) = %v, want %v", c.now, c.hwm, got, c.want)
		}
	}
}

func TestReadHWM(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "clock_hwm")
	if got := ReadHWM(p); got != 0 {
		t.Fatalf("missing file: %d", got)
	}
	for _, c := range []struct {
		content string
		want    int64
	}{
		{"1760000000\n", 1760000000},
		{"1760000000", 1760000000},
		{"  1760000000  \n", 1760000000},
		{"garbage\n", 0},
		{"-1\n", 0},
		{"0\n", 0},
		{"1760000000\nextra\n", 1760000000}, // 只取首行
	} {
		os.WriteFile(p, []byte(c.content), 0o644)
		if got := ReadHWM(p); got != c.want {
			t.Errorf("ReadHWM(%q) = %d, want %d", c.content, got, c.want)
		}
	}
}

// TestShellMirrorConstants 锁定 bin/hnc_clock.sh 的常量与 clockhwm 一致
// (写法参照 httpd power_test.go 的 TestPowerShellMirrorConstants)。
func TestShellMirrorConstants(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "bin", "hnc_clock.sh"))
	if err != nil {
		t.Skipf("read hnc_clock.sh: %v", err)
	}
	s := string(b)
	m := regexp.MustCompile(`HNC_CLOCK_MIN_TS=(\d+)`).FindStringSubmatch(s)
	if m == nil || m[1] != fmt.Sprint(MinUnix) {
		t.Errorf("hnc_clock.sh HNC_CLOCK_MIN_TS=%v, want %d", m, MinUnix)
	}
	m = regexp.MustCompile(`HNC_CLOCK_TOLERANCE=(\d+)`).FindStringSubmatch(s)
	if m == nil || m[1] != fmt.Sprint(BackTolerance) {
		t.Errorf("hnc_clock.sh HNC_CLOCK_TOLERANCE=%v, want %d", m, BackTolerance)
	}
}

func TestFileSane620(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clock_hwm")
	if !FileSane(path, 1800000000) {
		t.Fatal("初次启动被误作损坏")
	}
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"0", true}, {"0000\n", true}, {" 0001800000600\r\n", true}, {" 1800000601\n", false},
		{"\t1800000000 \r\n", true}, {"\v1800000000 \f", true},
		{"", false}, {"\n", false}, {"-1", false}, {"+0", false}, {"1\n2\n", false}, {"9999999999", false},
		{"1800000000\n\n", false}, {"1800000000\x00", false}, {"1800000 000", false},
		{fmt.Sprintf("%064d", 1800000000), true}, {fmt.Sprintf("%065d", 1800000000), false},
	} {
		if e := os.WriteFile(path, []byte(tc.body), 0600); e != nil {
			t.Fatal(e)
		}
		if FileSane(path, 1800000000) != tc.want {
			t.Errorf("水位 %q 应为 %t", tc.body, tc.want)
		}
	}
	if Sane(1800000000, MaxUnix+1) {
		t.Fatal("拒绝超界的持久化水位")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "absent"), path); err != nil {
		t.Fatal(err)
	}
	if FileSane(path, 1800000000) {
		t.Fatal("失效链接不等于文件缺失")
	}
	root := filepath.Join(t.TempDir(), "borrowed")
	if err := os.Symlink(dir, root); err != nil {
		t.Fatal(err)
	}
	if FileSane(filepath.Join(root, "other"), 1800000000) {
		t.Fatal("不应跟随目录链接")
	}
}
