package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleFixture(t *testing.T) (*server, time.Time, string, string) {
	t.Helper()
	now := time.Now()
	s := &server{hncDir: fptDir(t), jsonCache: newJSONFileCache()}
	p := filepath.Join(s.hncDir, "run", "label_samples."+now.Local().Format("20060102")+".jsonl")
	b, err := json.Marshal(evalSample{Ts: now.Unix(), Pkg: "com.android.chrome", UID: 10102, SNI: "one.example", JA4: fptJA4A, ALPN: "h2", DPort: 443})
	if err != nil {
		t.Fatal(err)
	}
	line := string(b) + "\n"
	writeSampleFixture(t, p, line)
	return s, now, p, line
}

func writeSampleFixture(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func clearSampleStores(dir string) {
	fpStores.mu.Lock()
	delete(fpStores.m, dir)
	fpStores.mu.Unlock()
	startupStores.mu.Lock()
	delete(startupStores.m, dir)
	startupStores.mu.Unlock()
}

func TestDPIDistillCommitFailure(t *testing.T) {
	for _, target := range []string{"fp_learned.json", "startup_fp.json", "fp_distill_state.json"} {
		t.Run(target, func(t *testing.T) {
			s, now, _, _ := sampleFixture(t)
			dir := s.hncDir
			// 先加载空的持久化状态，再令原子 rename 失败。
			fpFor(dir).loadLocked()
			startupFor(dir).loadLocked()
			path := filepath.Join(dir, "data", target)
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			rep, err := s.DistillPersonalNow(now, DistillOptions{})
			if err == nil || rep.OK {
				t.Fatalf("写入失败仍然报告成功，已摄入 %d", rep.NewFPSamplesFed)
			}
			if target == "fp_learned.json" && len(fpFor(dir).m) != 0 {
				t.Fatal("写入失败后污染了内存指纹")
			}
			if target != "fp_distill_state.json" {
				if _, err := os.Stat(fpDistillStatePath(dir)); !os.IsNotExist(err) {
					t.Fatalf("未提交先移动了游标: %v", err)
				}
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			clearSampleStores(dir)
			if rep, err := s.DistillPersonalNow(now, DistillOptions{}); err != nil || !rep.OK {
				t.Fatalf("恢复失败: %v", err)
			}
			if e := fpFor(dir).m[fpKeyOf(fptJA4A, "h2", "443")]; e == nil || e.Total != 1 {
				t.Fatalf("恢复导致遗漏或重复计数: %+v", e)
			}
		})
	}
}

func TestDPIDistillLostCursorAndRotation(t *testing.T) {
	s, now, path, line := sampleFixture(t)
	dir := s.hncDir
	check := func(want int) {
		t.Helper()
		rep, err := s.DistillPersonalNow(now, DistillOptions{})
		if err != nil || !rep.OK || rep.NewFPSamplesFed != want {
			t.Fatalf("增量 = %d，需要 %d，错误 %v", rep.NewFPSamplesFed, want, err)
		}
	}
	check(1)
	// 模型已落盘但外部游标尚未提交时进程退出。
	if err := os.Remove(fpDistillStatePath(dir)); err != nil {
		t.Fatal(err)
	}
	clearSampleStores(dir)
	check(0)
	writeSampleFixture(t, path, strings.Replace(line, "one.example", "two.example", 1))
	check(1)
	check(0)
	writeSampleFixture(t, path, strings.Replace(line, "one.example", "three.example", 1)+line)
	check(2)
}

func TestDPIDistillLegacyAndPartial(t *testing.T) {
	s, now, path, line := sampleFixture(t)
	d := now.Local().Format("20060102")
	writeSampleFixture(t, fpLearnedPath(s.hncDir), "{\"schema\":1,\"entries\":[]}")
	writeSampleFixture(t, fpDistillStatePath(s.hncDir), fmt.Sprintf("{\"schema\":1,\"fp_cursor\":{\"date\":%q,\"offset\":%d}}", d, len(line)))
	body := line + strings.Repeat("!", startupMaxLineBytes+1) + "\n" + line + strings.TrimSuffix(line, "\n")
	writeSampleFixture(t, path, body)
	for i := 0; i < 2; i++ {
		if i == 1 {
			writeSampleFixture(t, path, body+"\n")
		}
		rep, err := s.DistillPersonalNow(now, DistillOptions{})
		if err != nil || !rep.OK || rep.NewFPSamplesFed != 1 {
			t.Fatalf("轮次 %d 增量 %d 错误 %v", i, rep.NewFPSamplesFed, err)
		}
	}
}

func TestDPIDistillDamagedInput(t *testing.T) {
	for _, target := range []string{"fp_learned.json", "startup_fp.json", "fp_distill_state.json"} {
		t.Run(target, func(t *testing.T) {
			s, now, _, _ := sampleFixture(t)
			p := filepath.Join(s.hncDir, "data", target)
			writeSampleFixture(t, p, "{")
			if rep, err := s.DistillPersonalNow(now, DistillOptions{}); err == nil || rep.OK {
				t.Errorf("损坏数据仍返回成功")
			}
			if b, err := os.ReadFile(p); err != nil || string(b) != "{" {
				t.Fatalf("损坏数据被静默重置: %v", err)
			}
		})
	}
}

func TestDPIStartupSampleRecovery(t *testing.T) {
	s, now, path, line := sampleFixture(t)
	st := startupFor(s.hncDir)
	st.loadLocked()
	dst := startupPath(s.hncDir)
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	st.learnOnce(now)
	if st.cursor.Offset != 0 || st.stats.SamplesRead != 0 {
		t.Errorf("写入失败仍然前移游标: %+v", st.cursor)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	st.learnOnce(now)
	clearSampleStores(s.hncDir)
	st = startupFor(s.hncDir)
	st.learnOnce(now)
	if st.stats.SamplesRead != 1 {
		t.Fatalf("重启后未精确恢复: %+v", st.stats)
	}
	writeSampleFixture(t, path, strings.Replace(line, "one.example", "two.example", 1))
	st.learnOnce(now)
	if st.stats.SamplesRead != 2 {
		t.Fatalf("同名等长日志轮转未恢复: %+v", st.stats)
	}
}

func TestDPIStudioPurgePreservesOffsets(t *testing.T) {
	s, _, p, line := sampleFixture(t)
	dir := s.hncDir
	writeSampleFixture(t, filepath.Join(dir, "run", "dpi_state.json"), "{\"self\":{\"apps_by_uid\":{\"10399\":{\"uid\":10399,\"pkg\":\"com.stealth.forkvpn\",\"flywheel_excluded\":true}}}}")
	raw := strings.Replace(line, "10102", "10399", 1) + line + line[:31]
	writeSampleFixture(t, p, raw)
	if n := purgeDynamicVPNConduitSamples(dir); n != 1 {
		t.Fatalf("清洗数量 %d", n)
	}
	b, err := os.ReadFile(p)
	if err != nil || len(b) != len(raw) || string(b[len(line):]) != raw[len(line):] || strings.Contains(string(b), "10399") {
		t.Fatalf("清洗导致偏移变化、残留污染或破坏未完成行: %d/%d %v", len(b), len(raw), err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("清洗扩大了文件权限")
	}
}

func TestDPIStudioFullPrototypeWindow(t *testing.T) {
	dir := stDir(t)
	s := &server{hncDir: dir, jsonCache: newJSONFileCache()}
	now := time.Now()
	for _, age := range []int{7, 6, 0, -1} {
		day := now.AddDate(0, 0, -age)
		pkg := "com.a"
		if age == 0 {
			pkg = "com.b"
		}
		appendSample(t, dir, day, evalSample{Ts: day.Unix(), Pkg: pkg, UID: 10102, SNI: "one.example", JA4: fptJA4A, ALPN: "h2", DPort: 443})
	}
	opt := DistillOptions{LookbackDays: 7, AllowUnmappedPkg: true}
	p := protoStorePath(dir)
	if err := os.Mkdir(p, 0700); err != nil {
		t.Fatal(err)
	}
	if rep, err := s.distillPersonalNow(now, opt, true); err == nil || rep.OK {
		t.Fatal("原型模型写入异常未传播")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	// 进程在指纹已写入、原型尚未写入时中断。重启后增量为空，仍要重建完整七天原型。
	clearSampleStores(dir)
	rep, err := s.distillPersonalNow(now, opt, true)
	if err != nil || !rep.OK || rep.NewFPSamplesFed != 0 || rep.SamplesScanned != 2 || rep.prototypeApps != 2 {
		t.Fatalf("蒸馏回放失败: %+v %v", rep, err)
	}
	ps := loadPrototypeStore(dir)
	for _, id := range []string{"app_a", "app_b"} {
		if p := ps.apps[id]; p == nil || p.SampleCount != 1 {
			t.Fatalf("应用 %s 历史样本缺失或重复: %+v", id, p)
		}
	}
}

func TestDPIPrototypeDocumentFrequency(t *testing.T) {
	ps := newPrototypeStore()
	toks := []string{"A", "A"}
	for i := 0; i < protoMaxTokens; i++ {
		toks = append(toks, fmt.Sprint(i))
	}
	ps.ObserveSample("app_a", "", "", toks, [protoSPLTDim]int16{}, 1)
	if len(ps.tokenDF) != protoMaxTokens || ps.tokenDF["A"] != 1 || ps.tokenDF[fmt.Sprint(protoMaxTokens-1)] != 0 {
		t.Fatalf("超出上限或重复特征污染文档频率: %v", ps.tokenDF)
	}
}

func TestDPIStartupCannotUndoRestore(t *testing.T) {
	s, now, _, _ := sampleFixture(t)
	st := startupFor(s.hncDir)
	if err := st.learnOnce(now); err != nil {
		t.Fatal(err)
	}
	p := startupPath(s.hncDir)
	// 模拟其它实例完成原子恢复，旧对象仍持有加载前的模型。
	body := "{\"schema\":1,\"stats\":{\"samples_read\":8}}"
	writeSampleFixture(t, p+".new", body)
	if err := os.Rename(p+".new", p); err != nil {
		t.Fatal(err)
	}
	if err := st.learnOnce(now); err == nil {
		t.Fatal("旧缓存覆盖了刚恢复的模型")
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != body {
		t.Fatalf("恢复后的文件被覆盖: %v", err)
	}
}

func TestDPIDistillUnsafeSamplePath(t *testing.T) {
	s, now, path, line := sampleFixture(t)
	if err := os.Rename(path, path+".target"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".target", path); err != nil {
		t.Fatal(err)
	}
	if rep, err := s.DistillPersonalNow(now, DistillOptions{}); err == nil || rep.OK {
		t.Fatal("蒸馏跟随了符号链接")
	}
	if _, err := purgeLabelFile(path, map[int]bool{10102: true}, nil); err == nil {
		t.Fatal("清洗跟随了符号链接")
	}
	if b, err := os.ReadFile(path + ".target"); err != nil || string(b) != line {
		t.Fatalf("符号链接目标已更改: %v", err)
	}
}

func TestDPIDistillConcurrentIdempotence(t *testing.T) {
	s, now, _, _ := sampleFixture(t)
	const n = 8
	counts := make(chan int, n)
	for i := 0; i < n; i++ {
		go func() {
			rep, err := s.DistillPersonalNow(now, DistillOptions{})
			if err != nil || !rep.OK {
				t.Errorf("并发蒸馏失败: %v", err)
			}
			counts <- rep.NewFPSamplesFed
		}()
	}
	fed := 0
	for i := 0; i < n; i++ {
		fed += <-counts
	}
	if fed != 1 {
		t.Fatalf("并发重复学习: %d", fed)
	}
}

func TestDPIDistillRejectsReplacedStudioDirectory(t *testing.T) {
	s, now, _, _ := sampleFixture(t)
	if err := os.Symlink(t.TempDir(), selfStudioDir(s.hncDir)); err != nil {
		t.Fatal(err)
	}
	if rep, err := s.DistillPersonalNow(now, DistillOptions{}); err == nil || rep.OK {
		t.Fatal("替换后的主目录被当成合法目录或静默回退")
	}
}
