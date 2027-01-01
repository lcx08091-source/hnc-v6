package clockhwm

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestAnchorMidnight(t *testing.T) {
	wall := time.Date(2026, 9, 30, 23, 55, 0, 0, time.UTC)
	start := Anchor{Wall: wall.Unix(), Up: 3600, Boot: "f3c0de01-2315-49aa-b4b2-3562bb223556"}
	for _, tc := range []struct {
		seconds, elapsed int64
		ok               bool
	}{
		{299, 60, true}, {300, 60, false}, {300, 299, false}, {300, 300, true},
		{86400, 60, false}, {400 * 86400, 400 * 86400, true},
	} {
		cur := Anchor{Wall: start.Wall + tc.seconds, Up: start.Up + tc.elapsed, Boot: start.Boot}
		now := time.Unix(cur.Wall, 0).UTC()
		if DateOK(now, start.Project(cur, start.Wall)) != tc.ok {
			t.Errorf("墙钟 +%d 秒，开机 +%d 秒，可信应为 %v", tc.seconds, tc.elapsed, tc.ok)
		}
	}
	cur := Anchor{Wall: start.Wall + 3600, Up: start.Up + 3600, Boot: "00111111-aaaa-2222-bbbb-cccc11112222"}
	if DateOK(time.Unix(cur.Wall, 0).UTC(), start.Project(cur, start.Wall)) {
		t.Fatal("换代不能用两个 uptime 直接相减")
	}
}

func TestAnchorFile(t *testing.T) {
	dir := t.TempDir()
	if a, err := LoadAnchor(dir); err != nil || a != (Anchor{}) {
		t.Fatal("旧版无时间对时应兼容")
	}
	bid := "f3c0de01-2315-49aa-b4b2-3562bb223556"
	correct := Anchor{Wall: 1786233300, Up: 3600, Boot: bid}
	for _, line := range []string{"", "bad", "1786233300 0 1", "1786233300 3600 -\n\n", "01786233300 3600 -", "1786233300 3600 -\x00", "1786233300 -1 -", "1786233300 1786233301 -", correct.String(), correct.String() + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, AnchorName), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		a, err := LoadAnchor(dir)
		valid := line == correct.String() || line == correct.String()+"\n"
		if valid != (err == nil) || valid && a != correct {
			t.Errorf("时间对 %q 校验异常 %v，%v", line, a, err)
		}
	}
}

func TestFileSaneRollback(t *testing.T) {
	dir := t.TempDir()
	midnight := time.Date(2026, 10, 1, 0, 0, 0, 0, time.Local)
	a := Anchor{Wall: midnight.Add(time.Minute).Unix(), Boot: BootID()}
	path := filepath.Join(dir, "clock_hwm")
	if err := os.WriteFile(path, []byte(strconv.FormatInt(a.Wall, 10)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, AnchorName), []byte(a.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if FileSane(path, midnight.Add(-time.Minute).Unix()) {
		t.Error("回拨两分钟重开了上个月")
	}
	if !FileSane(path, midnight.Unix()) {
		t.Error("同日回拨一分钟应受容差保护")
	}
}
