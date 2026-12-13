//go:build unix

package runfs

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func createRescueFixture(t *testing.T, name string, data []byte) (src, dst string, st os.FileInfo) {
	t.Helper()
	src = filepath.Join(t.TempDir(), name)
	dst = filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	return
}
func TestRescueTailBoundaries(t *testing.T) {
	record := []byte("{\"n\":1}" + strings.Repeat(" ", 504) + "\n")
	body := bytes.Repeat(record, RescueMaxTailBytes/len(record))
	if len(body) != RescueMaxTailBytes {
		t.Fatal("fixture must fill the budget")
	}
	for _, extra := range []int{0, 1, 2} {
		prefix := append([]byte("{}\n"), bytes.Repeat([]byte(" "), extra)...)
		s, d, st := createRescueFixture(t, "sample.jsonl", append(prefix, body...))
		if err := MigrateRescueFile(s, d, st); err != nil {
			t.Fatal(err)
		}
		want := body
		if extra > 0 {
			want = body[len(record):]
		}
		got, err := os.ReadFile(d)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("prefix=%d bytes=%d expected=%d error=%v", extra, len(got), len(want), err)
		}
	}
	s, d, st := createRescueFixture(t, "sample.jsonl", []byte("{\"n\":3}"))
	if err := MigrateRescueFile(s, d, st); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(d)
	if err != nil || string(got) != "{\"n\":3}\n" {
		t.Errorf("subsequent append would corrupt last record: %q %v", got, err)
	}
	s, d, st = createRescueFixture(t, "oversize.jsonl", []byte("\""+strings.Repeat("a", RescueMaxTailBytes)+"\"\n"))
	if err := MigrateRescueFile(s, d, st); err == nil || !StillSource(s, st) {
		t.Error("source discarded with no complete tail")
	}
}
func TestRescueConcurrentConsumers(t *testing.T) {
	body := []byte("{\"n\":1}\n")
	s, d, st := createRescueFixture(t, "samples.jsonl", body)
	const workers = 8
	results := make(chan error, workers)
	var start sync.WaitGroup
	start.Add(1)
	for range workers {
		go func() { start.Wait(); results <- MigrateRescueFile(s, d, st) }()
	}
	start.Done()
	count := 0
	for range workers {
		if err := <-results; err == nil {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d consumers retired source", count)
	}
	if _, err := os.Stat(s); !os.IsNotExist(err) {
		t.Fatalf("source not retired: %v", err)
	}
	b, err := os.ReadFile(d)
	if err != nil || !bytes.Equal(b, body) {
		t.Fatalf("duplicate or missing rows: %q %v", b, err)
	}
	st, err = os.Stat(d)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Errorf("incorrect destination permissions: %v %v", st, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(d)); err != nil || len(entries) != 1 {
		t.Fatalf("temporary leak: %v %v", entries, err)
	}
}
func TestRescueRefusesHardlinkedTargetAndSourceAlias(t *testing.T) {
	body := []byte("{}")
	s, d, st := createRescueFixture(t, "sample.json", body)
	if err := MigrateRescueFile(s, s, st); err == nil || !StillSource(s, st) {
		t.Fatal("same source and destination accepted")
	}
	outside := filepath.Join(t.TempDir(), "external")
	if err := os.WriteFile(outside, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(outside, d); err != nil {
		t.Fatal(err)
	}
	if err := MigrateRescueFile(s, d, st); err == nil || !StillSource(s, st) {
		t.Fatal("external destination alias accepted")
	}
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(s, s+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s, body, 0600); err != nil {
		t.Fatal(err)
	}
	if err := MigrateRescueFile(s, d, st); err == nil {
		t.Fatal("superseded source accepted")
	}
	if _, err := os.Stat(s); err != nil {
		t.Fatal("successor removed")
	}
}
