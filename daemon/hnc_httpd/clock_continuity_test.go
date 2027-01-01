package main

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestClockRebootSameDayThenMidnight(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono, boot, auto := ledgerClocks(t)
	*auto = true
	*boot = time.Minute
	start := time.Date(2026, 9, 30, 23, 30, 0, 0, time.UTC)
	old := start.Add(-2 * time.Minute)
	writeFileT(t, filepath.Join(dir, "data", "clock_hwm"), fmt.Sprint(old.Unix()))
	writeFileT(t, filepath.Join(dir, "data", "clock_anchor"), fmt.Sprintf("%d 60000 01234567-0123-0123-0123-0123456789ab\n", old.Unix()))
	p := newPuEngine(dir, f.env())
	for i := 0; i <= 31; i++ {
		now := start.Add(time.Duration(i) * time.Minute)
		*mono, *boot = time.Duration(i+1)*time.Minute, time.Duration(i+1)*time.Minute
		f.ctr[f.route] = [2]uint64{10 + uint64(i)*mib, 7}
		if p.tick(now) == nil {
			t.Errorf("自动对时持续稳定，重启 %d 分钟后 %s 仍停采，%s", i, now, p.lastErr)
		}
		p.flush(now)
		if i == 3 {
			got := readFileStr(filepath.Join(dir, "data", "clock_hwm"))
			if got != fmt.Sprintln(now.Unix()) {
				t.Errorf("同日水位到 300 秒应保存 %d，实际 %q", now.Unix(), got)
			}
		}
	}
	r := p.report("cycle", start.Add(31*time.Minute))
	if r["since"] != start.Add(30*time.Minute).Unix() || r["totals"].(map[string]puRxTx)["cellular"].Total != 2*mib {
		t.Fatalf("真实换月后应有2 MiB，实际起点 %v，用量 %v", r["since"], r["totals"])
	}
}

func TestClockPhoneRollbackMonth(t *testing.T) {
	for _, cold := range []bool{false, true} {
		t.Run(fmt.Sprint(cold), func(t *testing.T) {
			dir, f := clockTestDir(t), ledgerPhone()
			mono, boot, _ := ledgerClocks(t)
			p := newPuEngine(dir, f.env())
			start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
			for _, i := range []int{-1, 0, 1} {
				now := start.Add(time.Duration(i) * time.Minute)
				*mono += time.Minute
				*boot += time.Minute
				f.ctr[f.route] = [2]uint64{10 + uint64(i+1)*mib, 7}
				if p.tick(now) == nil {
					t.Fatal("建账失败", p.lastErr)
				}
				p.flush(now)
			}
			if cold {
				clockForget(dir)
				p = newPuEngine(dir, f.env())
			}
			*mono += time.Minute
			*boot += time.Minute
			wrong := start.Add(-time.Minute)
			r := p.report("cycle", wrong)
			if r["since"] != start.Unix() || r["totals"].(map[string]puRxTx)["cellular"].Total != 2*mib || r["sources"].(map[string]any)["clock_pending"] != true {
				t.Errorf("两分钟回拨显示了上月，账期 %v，用量 %v", r["since"], r["totals"])
			}
			f.ctr[f.route] = [2]uint64{10 + 3*mib, 7}
			p.tick(wrong)
			p.flush(wrong)
			*mono += time.Minute
			*boot += time.Minute
			now := start.Add(3 * time.Minute)
			f.ctr[f.route] = [2]uint64{10 + 4*mib, 7}
			if p.tick(now) == nil {
				t.Fatal("校正后采样失败", p.lastErr)
			}
			p.flush(now)
			r = p.report("cycle", now)
			if got := r["totals"].(map[string]puRxTx)["cellular"].Total; got != 4*mib {
				t.Errorf("校正后应恢复 4 MiB，实际 %d", got)
			}
		})
	}
}

func TestClockPhoneMixedZonePending(t *testing.T) {
	dir, f := clockTestDir(t), ledgerPhone()
	mono, boot, _ := ledgerClocks(t)
	p := newPuEngine(dir, f.env())
	start := time.Date(2026, 9, 30, 23, 54, 0, 0, calTZ)
	if p.tick(start) == nil {
		t.Fatal("建立初值失败")
	}
	*mono += time.Minute
	*boot += time.Minute
	f.ctr[f.route] = [2]uint64{10 + puGiB, 7}
	if p.tick(start.Add(time.Minute)) == nil {
		t.Fatal("建账失败")
	}
	p.flush(start.Add(time.Minute))
	*mono += time.Minute
	*boot += time.Minute
	early := start.Add(6 * time.Minute)
	other := clockGuard{name: "app_usage"}
	if other.step(dir, early.UTC()) != clockOK {
		t.Fatal("当前时区未跨日的小幅校时应正常采样")
	}
	for _, cold := range []bool{false, true} {
		if cold {
			clockForget(dir)
			p = newPuEngine(dir, f.env())
		}
		r := p.report("cycle", early.UTC())
		if r["since"] != puCycleStart(start, 1).Unix() || r["totals"].(map[string]puRxTx)["cellular"].Total != puGiB || r["sources"].(map[string]any)["clock_pending"] != true {
			t.Errorf("异地时区先采样，原计费月被提前切换，重载 %v，账期 %v，用量 %v", cold, r["since"], r["totals"])
		}
	}
}

func TestClockTimelineRestoreAfterCorrection(t *testing.T) {
	for _, delta := range []int{0, 1, -1} {
		t.Run(fmt.Sprint(delta), func(t *testing.T) {
			dir := clockTestDir(t)
			a := newFgTB(t, fgStart())
			a.m.load(dir, a.now)
			for i := 0; i < 6; i++ {
				a.tick(tk, a.video(tk))
			}
			a.m.flush(a.now)
			b := newFgTB(t, fgStart().Add(time.Hour))
			b.m.load(dir, b.now.AddDate(0, 0, delta))
			for i := 0; i < 6; i++ {
				b.tick(tk, b.video(tk))
			}
			b.m.flush(b.now)
			d := fgLoadDay(dir, fgStart().Format("20060102"))
			if d == nil || len(d.Devices[fgMAC]) != 2 || d.Devices[fgMAC][0].Start != fgStart().Unix() || d.Devices[fgMAC][1].End != b.now.Unix() {
				t.Errorf("校时后应看到两段各 60 秒会话，读回 %+v", d)
			}
		})
	}
}
