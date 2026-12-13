package ruleseen

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeen620Format(t *testing.T) {
	const valid = "v1\t1735689600\t1797000000\t1\n02:11:22:33:44:55\t1796999999\n"
	for _, bad := range []string{"", "\n", valid[:len(valid)-1], valid + "x\n",
		strings.Replace(valid, "1796999999", "1800000000", 1),
		strings.Replace(valid, "1796999999", "0000000000", 1),
		strings.Replace(valid, "1735689600", "2145916800", 1),
		strings.Replace(valid, "v1", "v2", 1),
		strings.Replace(valid, "\t1\n", "\t01\n", 1),
		strings.Replace(valid, "02:", "0G:", 1),
		strings.Replace(valid, "02:", "02\x00", 1),
		strings.Replace(valid, "\t1\n", "\t2\n", 1) + "02:11:22:33:44:55\t1796999989\n",
	} {
		if _, err := decode([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("损坏表被采纳 %q: %v", bad, err)
		}
	}
	if s, err := decode([]byte(valid)); err != nil || s.Last["02:11:22:33:44:55"] != 1796999999 {
		t.Fatalf("%+v %v", s, err)
	}
	// 固定种子改变每个字段，包括长度、分隔符和非 ASCII。能接受的单行表必须是规范编码。
	const seed = 6201213
	r := rand.New(rand.NewPCG(seed, 1))
	for i := 0; i < 3000; i++ {
		b := []byte(valid)
		b[r.IntN(len(b))] = byte(r.Uint32())
		s, err := decode(b)
		if err != nil {
			continue
		}
		got, err := s.Encode()
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("seed %d 第%d项 %q -> %q %v", seed, i, b, got, err)
		}
	}
}

func TestSeen620MaximumAndRoundTrip(t *testing.T) {
	s := Snapshot{Since: 1735689600, Written: 1797000000, Last: make(map[string]int64)}
	for i := 0; i < MaxRows; i++ {
		s.Last[fmt.Sprintf("ce:11:22:33:%02x:%02x", i>>8, i&255)] = 1797000000 - int64(i)
	}
	b, err := s.Encode()
	if err != nil || len(b) != 475167 {
		t.Fatalf("上限表不完整 %d %v", len(b), err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, Name)
	if err = os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || got.Since != s.Since || got.Written != s.Written || !maps.Equal(got.Last, s.Last) {
		t.Fatalf("回读不一致 %v", err)
	}
	s.Last["ce:11:22:33:40:00"] = 1797000000
	if _, err = s.Encode(); err == nil {
		t.Fatal("超出上限仍可编码")
	}
	if err = os.Link(p, filepath.Join(dir, "copy")); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(dir); err == nil {
		t.Fatal("允许了非独占的记录")
	}
}
