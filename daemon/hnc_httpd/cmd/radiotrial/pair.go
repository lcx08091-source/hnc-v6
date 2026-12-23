//go:build hnc_trial_lab

// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"encoding/hex"
	"fmt"
	"hnc_httpd/internal/qmibands"
	"strings"
)

const lte = 4096
const nr = 1 << 19

// Never emit this frame on a terminal or put it in argv.
type pair struct {
	token             string
	mask              [2]int
	active, preferred int
	link              string
}

func (p pair) Format(s fmt.State, _ rune) { fmt.Fprint(s, "[private]") }
func (p pair) line() string {
	return fmt.Sprintf("R65 %s %d %d %d %d %s", p.token, p.mask[0], p.mask[1], p.active, p.preferred, p.link)
}
func parsePair(s string) (pair, bool) {
	var p pair
	if len(s) > 128 {
		return pair{}, false
	}
	_, err := fmt.Sscanf(s, "R65 %s %d %d %d %d %s", &p.token, &p.mask[0], &p.mask[1], &p.active, &p.preferred, &p.link)
	_, bad := hex.DecodeString(p.token)
	if err != nil || bad != nil || len(p.token) != 64 || strings.ToLower(p.token) != p.token || p.active < 0 || p.active > 2 || p.preferred < 0 || p.preferred > 2 ||
		(p.link != "UP" && p.link != "DOWN" && p.link != "NA") || s != p.line() {
		return pair{}, false
	}
	for _, v := range p.mask {
		if v < 1 || v > 0x1fffff || v&(1<<18) != 0 {
			return pair{}, false
		}
	}
	return p, true
}
func (p pair) ready() bool {
	if _, ok := parsePair(p.line()); !ok {
		return false
	}
	return p.active > 0 && p.active == p.preferred && p.link == "UP" && p.mask[p.active-1]&(lte|nr) == lte|nr && p.mask[2-p.active]&(lte|nr) != 0
}
func (p pair) temporary() pair {
	p.mask[p.active-1] &^= nr
	return p
}
func (p pair) slots(rats [2]string) (out [2]qmibands.MappingRAT) {
	for i, v := range p.mask {
		out[i].Service = rats[i]
		switch v & (nr | lte) {
		case nr | lte:
			out[i].Mode = "lte_nr"
		case lte:
			out[i].Mode = "lte"
		case nr:
			out[i].Mode = "nr"
		}
	}
	return out
}
func cache(s string) (out [2]string) {
	parts := strings.Split(s, ",")
	if len(parts) != 2 {
		return
	}
	for i, v := range parts {
		switch strings.ToUpper(strings.TrimSpace(v)) {
		case "NR", "NR_SA", "NR-SA", "NRSA", "5GSA", "5G_SA", "5G-SA", "5G":
			out[i] = "nr"
		case "LTE", "LTE_CA", "LTE-CA", "4G":
			out[i] = "lte"
		}
	}
	return
}
