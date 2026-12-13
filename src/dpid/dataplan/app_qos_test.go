package dataplan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppQoSRequiresCurrentUnambiguousCategories(t *testing.T) {
	const raw = `{"generated_ts":1000,"entries":[
 {"ip":"192.0.2.1","category":"game","last_seen":970},
 {"ip":"192.0.2.2","category":"ads","last_seen":970},
 {"ip":"::ffff:192.0.2.2","category":"game","last_seen":975},
 {"ip":"192.0.2.3","category":"game","last_seen":980,"inferred":true},
 {"ip":"192.0.2.4","category":"ads","last_seen":980,"ambiguous":true},
 {"ip":"192.0.2.5","category":"game","last_seen":699},
 {"ip":"192.0.2.6","category":"game","last_seen":1020},
 {"ip":"198.18.1.1","category":"game","last_seen":999},
 {"ip":"192.168.1.1","category":"game","last_seen":999},
 {"ip":"2001:0db8::2","category":"system","last_seen":980}]}`
	if got := AppQoSIPLines([]byte(raw), 1000); got != "ip 1 192.0.2.1\nip 3 2001:db8::2\n" {
		t.Fatalf("unsafe QoS output %q", got)
	}
	for _, input := range []string{raw[:len(raw)-1], strings.Replace(raw, "1000", "500", 1), strings.Replace(raw, "1000", "1006", 1)} {
		if got := AppQoSIPLines([]byte(input), 1000); got != "" {
			t.Fatalf("invalid snapshot allowed %s", got)
		}
	}
}
func TestQoSInputFileBoundary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(path, []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if string(ReadAppMap(path)) != "ok" || ReadAppMap(link) != nil || ReadAppMap(dir) != nil {
		t.Fatal("wrong file boundary")
	}
	if err := os.Truncate(path, maxAppMapSize+1); err != nil {
		t.Fatal(err)
	}
	if ReadAppMap(path) != nil {
		t.Fatal("oversized file accepted")
	}
}

func TestQoSRejectsAliasedApplicationMap(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ip_app_map.json")
	alias := filepath.Join(dir, "other")
	raw := []byte(`{"generated_ts":1000,"entries":[{"ip":"192.0.2.8","category":"game","last_seen":999}]}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if got := CurrentAppQoSIPLines(dir, 1000); got != want {
			t.Errorf("plan IP lines=%q, want %q", got, want)
		}
	}
	const valid = "ip 1 192.0.2.8\n"
	check(valid)
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	if ReadAppMap(path) != nil || ReadAppMap(alias) != nil {
		t.Error("hard-linked application map accepted")
	}
	check("")
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	check(valid)
}
