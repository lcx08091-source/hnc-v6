//go:build !linux && !android

package main

import "errors"

func readV6SpecialClass(dir, iface string, idx, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
	return v6SpecialState{}, errors.New("tc: special class verification unsupported")
}
