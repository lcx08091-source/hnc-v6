// SPDX-License-Identifier: GPL-3.0-only
// The standalone probe is separate from the daemon and never opens a cell
// measurement or setting interface. Its entire output alphabet is fixed here.
package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"

	"hnc_httpd/internal/qmibands"
)

func summary(c qmibands.ClientCheck) string {
	masks := "?"
	switch c.Masks {
	case qmibands.Observed:
		masks = "E"
		if c.LegacyLTE {
			masks = "B"
		}
	case qmibands.Ambiguous:
		masks = "D"
	}
	lte, nr := "?", "?"
	switch c.LTE {
	case "empty":
		lte = "E"
	case "locked":
		lte = "L"
	}
	switch c.NR {
	case "unlocked":
		nr = "U"
	case "locked":
		nr = "L"
	}
	return masks + lte + nr
}

func main() {
	if len(os.Args) != 1 || runtime.GOOS != "android" || runtime.GOARCH != "arm64" || os.Geteuid() != 0 {
		os.Exit(2)
	}
	ctx, done := context.WithTimeout(context.Background(), 11*time.Second)
	defer done()
	s := qmibands.CheckConsistency(ctx)
	if ctx.Err() != nil {
		os.Exit(3)
	}
	fmt.Printf("Q63 %s %s\n", summary(s[0]), summary(s[1]))
}
