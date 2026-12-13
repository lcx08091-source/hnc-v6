//go:build !linux && !android

package main

func dpNativeFilters(dir, iface string, h *dpReadHealth) (string, bool) { return "", false }
