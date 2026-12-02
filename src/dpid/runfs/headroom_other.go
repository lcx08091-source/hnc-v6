//go:build !linux && !android

package runfs

func BeginWrite(string, int) (func(), error) { return func() {}, nil }
func Rejected() uint64                       { return 0 }
