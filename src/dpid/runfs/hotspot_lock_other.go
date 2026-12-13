//go:build !linux

package runfs

import "os"

// 热点实时租约仅用于 Android / Linux。离线目录不依赖 flock。
func exclusiveHolder(*os.File) bool { return false }
