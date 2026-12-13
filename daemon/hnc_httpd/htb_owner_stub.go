//go:build !linux && !android

package main

func currentHTBParent(string, int) (uint32, bool) { return 0, false }
