package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDNSRemovalResult620(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		wantOK       bool
		wantRuns     int
	}{
		{"removed", "echo DNSTK=off", true, 1},
		{"lock busy", "if [ ! -f \"$HNC_DIR/retry\" ]; then : > \"$HNC_DIR/retry\"; exit 1; fi; echo DNSTK=off", true, 2},
		{"wrong state", "echo DNSTK=on", false, 2},
		{"empty", "exit 0", false, 2},
		{"malformed", "echo DNSTK=off; /bin/dd if=/dev/zero bs=4096 count=64 2>/dev/null", false, 2},
		{"exit failure", "echo DNSTK=off; exit 1", false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("HNC_DIR", dir+"/wrong")
			t.Setenv("HNC", dir+"/wrong2")
			if err := os.Mkdir(dir+"/bin", 0700); err != nil {
				t.Fatal(err)
			}
			body := "#!/bin/sh\n[ \"$1\" = remove ] && [ \"$HNC_DIR\" = \"$HNC\" ] || exit 3\necho run >> \"$HNC_DIR/log\"\n" + tc.script + "\n"
			if err := os.WriteFile(dir+"/bin/dns_takeover.sh", []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := removeDNSTakeover(ctx, dir)
			if (err == nil) != tc.wantOK {
				t.Fatalf("cleanup result %v", err)
			}
			if data, e := os.ReadFile(dir + "/log"); e != nil || strings.Count(string(data), "run\n") != tc.wantRuns {
				t.Fatalf("attempts=%q err=%v", data, e)
			}
		})
	}
}

func TestDNSRemovalDeadline620(t *testing.T) {
	dir := t.TempDir()
	if e := os.Mkdir(dir+"/bin", 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(dir+"/bin/dns_takeover.sh", []byte("#!/bin/sh\nexec /bin/sleep 5\n"), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := removeDNSTakeover(ctx, dir)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("waited %v, err=%v", time.Since(start), err)
	}
}
