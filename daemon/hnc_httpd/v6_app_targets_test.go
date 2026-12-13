//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAppTargetsStrictEncoding(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "run", appTargetFile)
	if targets, err := readAppTargets(dir); err != nil || len(targets) != 0 {
		t.Fatal(targets, err)
	}
	for _, s := range []string{"", "wlan2 5 active", "wlan2 05 active\n", "ifb0 5 active\n", "rmnet_data0 5 active\n", "tun0 5 retire\n", "wlan2 2147483648 active\n", "wlan2\t5 active\n", "wlan2 5 bogus\n", "wlan2 5 active\n\n", "wlan2 5 active\nwlan2 6 retire\n", "wlan2 5 active\nwlan3 5 active\n", "wlan3 5 active\nwlan2 6 retire\n", "wlan2 5 active\x00\n", strings.Repeat("x", 4097)} {
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := beginNativeAppTargets(dir, []string{"wlan2"}, []int{5}, true); err == nil {
			t.Fatalf("accepted %q", s)
		}
		if got, err := os.ReadFile(file); err != nil || string(got) != s {
			t.Fatal("replaced damaged inventory", err)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("wlan2 5 active\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, file); err != nil {
		t.Fatal(err)
	}
	if _, err := beginNativeAppTargets(dir, []string{"wlan3"}, []int{6}, true); err == nil {
		t.Fatal("followed symlink")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != "wlan2 5 active\n" {
		t.Fatal("overwrote symlink target")
	}
}

func TestAppTargetsIdentityMerge(t *testing.T) {
	old := appTargets{{"ap0", 11, false}, {"rndis0", 12, true}, {"wlan2", 21, false}, {"wlan3", 22, false}}
	sentinel := errors.New("incomplete dump")
	if _, err := mergeAppTargets(old, nil, nil, func(string) (int, error) { return 0, sentinel }); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	desired := appTargets{{"ap0", 11, true}, {"wlan2", 23, false}, {"wlan4", 25, false}}
	got, err := mergeAppTargets(old, []string{"wlan4", "wlan2"}, []int{25, 23}, func(s string) (int, error) {
		switch s {
		case "ap0":
			return 11, nil
		case "rndis0":
			return 0, nil
		case "wlan3":
			return 35, nil
		}
		return 0, sentinel
	})
	if err != nil || !reflect.DeepEqual(got, desired) {
		t.Fatalf("targets %+v %v", got, err)
	}
}

func TestAppTargetsPublicationAndRecovery(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	path := func(name string) string { return filepath.Join(dir, "run", name) }
	expect := func(name, data string) {
		t.Helper()
		b, e := os.ReadFile(path(name))
		if data == "" {
			if !os.IsNotExist(e) {
				t.Fatalf("%s still exists: %s %v", name, b, e)
			}
			return
		}
		if e != nil || string(b) != data {
			t.Fatalf("%s = %q err=%v, want %q", name, b, e, data)
		}
	}
	oldIndex, oldRoot := nlResolveIfaceIndexFn, nlLimitRootOwnedFn
	indexes := map[string]int{"wlan2": 5, "wlan3": 6}
	nlResolveIfaceIndexFn = func(s string) (int, error) { return indexes[s], nil }
	nlLimitRootOwnedFn = func(string, string, int) bool { return true }
	t.Cleanup(func() { nlResolveIfaceIndexFn = oldIndex; nlLimitRootOwnedFn = oldRoot })
	for _, name := range []string{"app_limits.full_state.sig", "app_limits.applied.sig"} {
		if err := os.WriteFile(path(name), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	targets, err := beginNativeAppTargets(dir, []string{"wlan3", "wlan2"}, []int{6, 5}, true)
	if err != nil {
		t.Fatal(err)
	}
	const both = "wlan2 5 active\nwlan3 6 active\n"
	expect(appTargetFile, both)
	expect("app_limits.devs", "")
	expect("app_limits.full_state.sig", "")
	expect("app_limits.applied.sig", "")
	indexes["wlan3"] = 7
	if err := targets.finish(dir, true, nil, nil, nil); err == nil {
		t.Fatal("ifindex changed before commit")
	}
	expect(appTargetFile, both)
	indexes["wlan3"] = 6
	as := []V6AppLimitSlotAssignment{{MAC: "a", Mid: 1, ClassMinor: 0x9001, Slot: 1}, {MAC: "a", Mid: 1, ClassMinor: 0x9002, Slot: 2}, {MAC: "b", Mid: 12, ClassMinor: 0x9003, Slot: 3}}
	if err := targets.finish(dir, true, as, map[uint16]uint16{0x9e01: 0x100}, map[string]string{"a": "192.168.43.5"}); err != nil {
		t.Fatal(err)
	}
	expect("app_limits.devs", "wlan2 100\nwlan2 12\nwlan3 100\nwlan3 12\n")
	want := ""
	for _, s := range []string{"wlan2", "wlan3"} {
		want += strings.ReplaceAll("DEV @ 100 1 192.168.43.5\nDEF @ 1:100 1:9e01\nAPP @ 1:100 1:9001\nAPP @ 1:100 1:9002\nDEV @ 12 12 -\nAPP @ 1:12 1:9003\n", "@", s)
	}
	expect("app_limits.tree", want)
	if err := targets.finish(dir, false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	expect("app_limits.devs", "")
	expect("app_limits.tree", "")
	expect(appTargetFile, "")
}

func TestAppTargetsRetireAndRetry(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, "run", name) }
	if err := os.MkdirAll(path(""), 0700); err != nil {
		t.Fatal(err)
	}
	put := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"wlan2", "wlan3", "wlan4", "ifb0", "rmnet0"} {
		put("tc_ifindex_"+name, "6\n")
	}
	put("tc_ifindex_wlan5", "7\n")
	oldResolve := v6ResolveIfaceIndexFn
	v6ResolveIfaceIndexFn = func(name string) (int, error) {
		if name == "wlan5" {
			return 9, nil
		}
		return 6, nil
	}
	t.Cleanup(func() { v6ResolveIfaceIndexFn = oldResolve })
	sentinel := errors.New("class dump unavailable")
	if _, err := legacyAppTargets(dir, []string{"wlan2", "wlan4"}, func(int) (map[string]HTBClassStat, error) { return nil, sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("class read failure ignored: %v", err)
	}
	calls := 0
	got, err := legacyAppTargets(dir, []string{"wlan4", "wlan2"}, func(idx int) (map[string]HTBClassStat, error) {
		if idx != 6 {
			t.Fatal("foreign index", idx)
		}
		calls++
		return map[string]HTBClassStat{"1:9e05": {HandleRaw: 0x19e05}}, nil
	})
	if err != nil || calls != 1 || !reflect.DeepEqual(got, appTargets{{"wlan3", 6, true}}) {
		t.Fatalf("candidates %+v calls %d err %v", got, calls, err)
	}
	put(appTargetFile, "wlan3 6 active\n")
	put("app_limits.devs", "wlan3 5\n")
	put("app_limits.tree", "DEV wlan3 5 5 192.168.44.9\nDEV wlan3 5 5 -\nDEV wlan3 5 7 -\nAPP wlan3 1:5 1:9001\nDEV wlan2 5 5 -\n")
	if err := os.Mkdir(path("app_limit.dirty"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := got.finish(dir, false, nil, nil, nil); err == nil || errors.Is(err, errAppTargetsRetiring) {
		t.Fatalf("failed retry publication incorrectly committed: %v", err)
	}
	if records, err := readAppTargets(dir); err != nil || len(records) != 1 || records[0].retire {
		t.Fatalf("lost evidence after failed publication %+v %v", records, err)
	}
	if err := os.Remove(path("app_limit.dirty")); err != nil {
		t.Fatal(err)
	}
	if err := got.finish(dir, false, nil, nil, nil); !errors.Is(err, errAppTargetsRetiring) {
		t.Fatal(err)
	}
	if records, err := readAppTargets(dir); err != nil || !reflect.DeepEqual(records, got) {
		t.Fatalf("lost retirement %+v %v", records, err)
	}
	if _, err := os.Stat(path("app_limit.dirty")); err != nil {
		t.Fatal(err)
	}
	if b, e := os.ReadFile(path("app_limits.tree")); e != nil || string(b) != "DEV wlan3 5 5 -\n" {
		t.Fatalf("recovery hints: %q %v", b, e)
	}
	for _, name := range []string{"tc_restore_pending", "app_limits.devs"} {
		if _, err := os.Stat(path(name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s %v", name, err)
		}
	}
}
