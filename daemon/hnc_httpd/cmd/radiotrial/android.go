//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
	"hnc_httpd/internal/qmibands"
)

var trustedDEX string // set by tools/radio-trial/build.sh

func cleanEnv() []string {
	env := []string{"PATH=/system/bin", "LC_ALL=C"}
	for _, k := range []string{"ANDROID_ROOT", "ANDROID_DATA", "ANDROID_ART_ROOT", "ANDROID_I18N_ROOT", "ANDROID_TZDATA_ROOT", "ANDROID_RUNTIME_ROOT", "ANDROID_SYSTEM_EXT_ROOT", "ANDROID_STORAGE", "EXTERNAL_STORAGE", "BOOTCLASSPATH", "DEX2OATBOOTCLASSPATH", "SYSTEMSERVERCLASSPATH", "STANDALONE_SYSTEMSERVER_JARS"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func companion(exe string) (string, []byte) {
	path := filepath.Join(filepath.Dir(exe), "lab.dex")
	b, err := runfs.ReadRegular(path, 1<<20)
	if err != nil || len(b) == 0 || fmt.Sprintf("%x", sha256.Sum256(b)) != trustedDEX {
		return "", nil
	}
	return path, b
}

// Keep the DEX alive if the parent shell exits and removes its payload.
func protect(dir string, b []byte) (string, func(), bool) {
	path := filepath.Join(dir, "trial65.dex")
	st, err := os.Lstat(path)
	if err == nil {
		if !runfs.ValidRegular(st) || st.Mode().Perm() != 0400 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return "", nil, false
		}
	} else if !os.IsNotExist(err) {
		return "", nil, false
	}
	st, err = runfs.PublishSnapshot(path, b, 0400, st)
	if err != nil {
		return "", nil, false
	}
	return path, func() {
		if runfs.StillSource(path, st) {
			_ = os.Remove(path)
		}
	}, true
}

type limitedOutput []byte

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(*b)+len(p) > 160 {
		return 0, os.ErrInvalid
	}
	*b = append(*b, p...)
	return len(p), nil
}

func phoneCall(ctx context.Context, dex, op, input string) string {
	ctx, stop := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer stop()
	cmd := exec.CommandContext(ctx, "/system/bin/app_process", "/", "io.hnc.applabel.Trial", op)
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Env = append(cleanEnv(), "CLASSPATH="+dex)
	cmd.Stdin = strings.NewReader(input)
	var out limitedOutput
	cmd.Stdout = &out
	err := cmd.Run()
	s, ok := strings.CutSuffix(string(out), "\n")
	if !ok || ctx.Err() != nil {
		return "UNCERTAIN"
	}
	if err == nil {
		if s == "ACCEPTED" && (op == "drop" || op == "back") {
			return s
		}
		if _, ok := parsePair(s); ok && (op == "read" || op == "verify") {
			return s
		}
	} else if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 1 {
		switch s {
		case "CHANGED", "DENIED", "LOCKED", "CALL", "LOCATION", "MODEL", "UNAVAILABLE", "REFUSED":
			return s
		}
	}
	return "UNCERTAIN"
}

func technologies(ctx context.Context) [2]string {
	ctx, stop := context.WithTimeout(ctx, time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "/system/bin/getprop", "gsm.network.type")
	cmd.Env = cleanEnv()
	var out limitedOutput
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return [2]string{}
	}
	return cache(string(out))
}

func measure(ctx context.Context) (qmibands.MappingSample, bool) {
	ctx, stop := context.WithTimeout(ctx, 5500*time.Millisecond)
	defer stop()
	type result struct {
		data qmibands.MappingSample
		ok   bool
	}
	done := make(chan result, 1)
	go func() {
		v, ok := qmibands.SampleMapping(ctx)
		done <- result{v, ok}
	}()
	select {
	case r := <-done:
		return r.data, r.ok && ctx.Err() == nil
	case <-ctx.Done():
		return qmibands.MappingSample{}, false
	}
}
