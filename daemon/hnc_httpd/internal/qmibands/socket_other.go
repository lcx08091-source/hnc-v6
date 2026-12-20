//go:build !linux || (!amd64 && !arm64 && !arm)

package qmibands

import "syscall"

func openTransport() (transport, error) { return nil, syscall.EAFNOSUPPORT }
