//go:build !linux && !android

package runfs

func CheckWrite(string, int) error { return nil }
func Rejected() uint64             { return 0 }
