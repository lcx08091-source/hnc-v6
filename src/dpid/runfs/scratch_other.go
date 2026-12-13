//go:build !linux && !android

package runfs

import (
	"errors"
	"time"
)

// 缺少 Linux 进程与文件归属核验时保留原目录。
func PruneScratch(string, time.Time) (int, error) { return 0, errors.ErrUnsupported }

func PruneRuleCandidates(string, time.Time) (int, error) { return 0, errors.ErrUnsupported }
