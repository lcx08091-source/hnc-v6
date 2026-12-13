//go:build !linux && !android

package main

import "testing"

// 非 Linux 目标仍走原有空实现，不包含内核过滤器替身。
func installCompatPoliceFixture(t *testing.T, _ bool) func(string, ...string) error {
	t.Helper()
	return func(string, ...string) error { return errNetlinkUnsupportedOS }
}
