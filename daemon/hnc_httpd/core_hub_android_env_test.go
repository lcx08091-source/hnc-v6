package main

import (
	"strings"
	"testing"
)

func TestHubAndroidQRuntimeEnv(t *testing.T) {
	const key = "ANDROID_RUNTIME_ROOT"
	const system = "/apex/com.android.runtime"
	for _, v := range []string{system, "", "/data/local/tmp/fake", system + ":/tmp"} {
		t.Setenv(key, v)
		n := 0
		for _, entry := range hubSanitizedAndroidEnv() {
			if strings.HasPrefix(entry, key+"=") {
				n++
				if entry != key+"="+system || v != system {
					t.Fatal("unexpected runtime root forwarded")
				}
			}
		}
		if (v == system && n != 1) || (v != system && n != 0) {
			t.Fatalf("root %q forwarded %d times", v, n)
		}
	}
}
