package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"testing"
)

// 这两张表和采样器共用互斥锁。查询到的可变对象不得回写它们。
func installAppDayFixture(t testing.TB, d *appUsageDay, pending bool) {
	t.Helper()
	appUsage.mu.Lock()
	old, wait := appUsage.day, appUsage.pending
	appUsage.day, appUsage.pending = d, nil
	if pending {
		appUsage.day, appUsage.pending = nil, d
	}
	appUsage.mu.Unlock()
	t.Cleanup(func() {
		appUsage.mu.Lock()
		appUsage.day, appUsage.pending = old, wait
		appUsage.mu.Unlock()
	})
}

func TestAppDayQuerySnapshot(t *testing.T) {
	const key = "aa:bb:cc:00:00:01|chat"
	for _, pending := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending=%t", pending), func(t *testing.T) {
			dir := t.TempDir()
			d := &appUsageDay{
				dir: dir, Date: "20240229", blank: true,
				Hours:     map[string]map[string][2]uint64{"08": {key: {11, math.MaxUint64}}, "12": {}},
				Apps:      map[string]appUsageMeta{"chat": {Name: "消息<&>", Category: "social"}},
				Active:    map[string]map[string]uint32{"08": {key: 123}},
				Seen:      map[string][2]int64{key: {10, 20}},
				EventLoss: []usageLoss{{Reason: "queue_full", Start: 2, End: 3, Count: 4}},
				Unknown:   map[string]*appUnknownAgg{"example.test": {B: 11, M: []string{"aa:bb:cc:00:00:01"}, S: "cdn.example.test"}},
				Inferred:  map[string][2]uint64{key: {0, 1}},
				FP:        map[string][2]uint64{key: {2, 3}},
				FPW:       map[string]float64{key: 4.5},
				User:      map[string][2]uint64{key: {7, 8}},
				simApps:   map[string]appUsageMeta{"fake": {Name: "预览"}},
			}
			installAppDayFixture(t, d, pending)
			check := func() *appUsageDay {
				t.Helper()
				// 原有语义是按日表持久化字段构造独立视图，私有采样状态不能被带出去。
				raw, err := marshalAppDay(d)
				if err != nil {
					t.Fatal(err)
				}
				var want appUsageDay
				if err = json.Unmarshal(raw, &want); err != nil {
					t.Fatal(err)
				}
				got, err := copyAppUsageDay(dir, d.Date)
				if err != nil || !reflect.DeepEqual(got, &want) {
					t.Fatalf("snapshot=%+v, want=%+v err=%v", got, &want, err)
				}
				return got
			}
			c := check()
			before, err := marshalAppDay(d)
			if err != nil {
				t.Fatal(err)
			}
			c.Hours["08"][key] = [2]uint64{}
			delete(c.Hours, "12")
			delete(c.Active["08"], key)
			delete(c.Apps, "chat")
			delete(c.Seen, key)
			c.Unknown["example.test"].M[0] = "edited"
			c.Unknown["example.test"].B = 0
			c.EventLoss[0].Count = 0
			delete(c.Inferred, key)
			delete(c.FP, key)
			delete(c.FPW, key)
			delete(c.User, key)
			if after, err := marshalAppDay(d); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("查询修改了采样状态: %v", err)
			}
			check()
			d.Apps["chat"] = appUsageMeta{Name: "bad\xff"}
			d.Inferred = map[string][2]uint64{}
			d.Seen["aa:bb:cc:00:00:02|app\xff"] = [2]int64{2, 4}
			d.Seen["aa:bb:cc:00:00:02|app\xfe"] = [2]int64{4, 8}
			d.Unknown["example.test"].M = []string{}
			check()
			for _, weight := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
				d.FPW[key] = weight
				if got, err := copyAppUsageDay(dir, d.Date); got != nil || !errors.Is(err, errAppDay) {
					t.Fatalf("invalid weight: %v %v", got, err)
				}
			}
			delete(d.FPW, key)
			d.Unknown["broken"] = nil
			if got, err := copyAppUsageDay(dir, d.Date); got != nil || !errors.Is(err, errAppDay) {
				t.Fatal("损坏去向记录被当作有效数据")
			}
		})
	}
}

func TestAppDayQueryDuringSample(t *testing.T) {
	const id = "aa:bb:cc:00:00:01|chat"
	d := &appUsageDay{dir: t.TempDir(), Date: "20270101",
		Hours:   map[string]map[string][2]uint64{"0": {id: {}}},
		Active:  map[string]map[string]uint32{"0": {id: 0}},
		Unknown: map[string]*appUnknownAgg{"example.test": {}},
	}
	installAppDayFixture(t, d, false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := uint64(1); i <= 1000; i++ {
			appUsage.mu.Lock()
			d.Hours["0"][id] = [2]uint64{i, 0}
			d.Active["0"][id] = uint32(i)
			d.Unknown["example.test"].B = i
			appUsage.mu.Unlock()
		}
	}()
	defer func() { <-done }()
	for range 100 {
		r, err := copyAppUsageDay(d.dir, d.Date)
		if err != nil {
			t.Fatal(err)
		}
		if n := r.Hours["0"][id][0]; n != uint64(r.Active["0"][id]) || n != r.Unknown["example.test"].B {
			t.Fatal("同一视图混入了不同采样批次")
		}
	}
}

func BenchmarkAppDayQueryCopy(b *testing.B) {
	for _, devices := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("%ddevices", devices), func(b *testing.B) {
			dir := b.TempDir()
			d := &appUsageDay{dir: dir, Date: "20240229", Hours: map[string]map[string][2]uint64{}, Apps: map[string]appUsageMeta{}, Active: map[string]map[string]uint32{}, Seen: map[string][2]int64{}}
			const apps = 10
			for hour := range 24 {
				h := strconv.Itoa(hour)
				d.Hours[h] = map[string][2]uint64{}
				d.Active[h] = map[string]uint32{}
				for i := range devices {
					for a := range apps {
						id := "app" + strconv.Itoa(a)
						key := fmt.Sprintf("aa:bb:cc:00:00:%02x|%s", i, id)
						d.Hours[h][key] = [2]uint64{10007, 83001}
						d.Active[h][key] = 60
						d.Apps[id] = appUsageMeta{Name: id}
						d.Seen[key] = [2]int64{1, 60}
					}
				}
			}
			installAppDayFixture(b, d, false)
			b.ReportAllocs()
			for b.Loop() {
				r, err := copyAppUsageDay(dir, d.Date)
				if err != nil || len(r.Hours["23"]) != devices*apps || len(r.Active["0"]) != devices*apps {
					b.Fatal("incomplete snapshot", err)
				}
			}
		})
	}
}
