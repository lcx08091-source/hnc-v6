package main

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"hnc.io/dpid/runfs"
)

// DPID 整个生命周期持有 dpid.lock。进程内只有当前这次预记可以主动撤回，
// 避免正常停采、热点关开或重复尝试顺手清空其他真实的近期记录。
var crashArm struct {
	sync.Mutex
	path string
	info os.FileInfo
	ts   int64
}

func readCrashMarks(path string, now time.Time) ([]int64, os.FileInfo, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	b, err := runfs.ReadRegularTail(path, st, runfs.CrashMaxBytes+1)
	if err != nil {
		return nil, st, err
	}
	if len(b) > runfs.CrashMaxBytes {
		n := bytes.IndexByte(b, '\n')
		if n < 0 || n == len(b)-1 {
			return nil, st, errors.New("missing complete protection tail")
		}
		b = b[n+1:]
	}
	marks, valid := runfs.RecentCrashMarks(b, now)
	if !valid {
		return marks, st, errors.New("invalid protection record")
	}
	return marks, st, nil
}

func updateCrashArm(runDir string, arm bool) error {
	crashArm.Lock()
	defer crashArm.Unlock()
	path := filepath.Join(runDir, crashFlagFile)
	now := time.Now()
	recent, st, err := readCrashMarks(path, now)
	if err != nil {
		return err
	}
	ours := crashArm.path == path && crashArm.info != nil && st != nil && runfs.StillSource(path, crashArm.info) &&
		len(recent) > 0 && recent[len(recent)-1] == crashArm.ts
	if ours {
		recent = recent[:len(recent)-1]
	}
	if arm {
		recent = append(recent, now.Unix())
	} else if st == nil || !ours && len(recent) > 0 {
		return nil
	}
	if st != nil && !runfs.StillSource(path, st) {
		return errors.New("protection file changed")
	}
	if len(recent) == 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
	} else {
		var body []byte
		for _, ts := range recent {
			body = strconv.AppendInt(body, ts, 10)
			body = append(body, '\n')
		}
		if len(body) > runfs.CrashMaxBytes {
			return errors.New("protection file full")
		}
		if err := runfs.WriteAtomic(path, body, 0600, false); err != nil {
			return err
		}
	}
	crashArm.info = nil
	if arm {
		written, err := os.Lstat(path)
		if err != nil {
			return err
		}
		crashArm.path, crashArm.info, crashArm.ts = path, written, now.Unix()
	}
	return nil
}

func armCrashFlag(runDir string) {
	if err := updateCrashArm(runDir, true); err != nil {
		log.Printf("WARN: arm crash flag: %v", err)
	}
}
func clearCrashFlag(runDir string) {
	if err := updateCrashArm(runDir, false); err != nil {
		log.Printf("WARN: keep crash flag: %v", err)
	}
}

func checkCrashLoop(runDir string) string {
	recent, _, err := readCrashMarks(filepath.Join(runDir, crashFlagFile), time.Now())
	if err != nil {
		log.Printf("WARN: incomplete crash protection history: %v", err)
	}
	if len(recent) >= maxCrashesAllowed {
		return fmt.Sprintf("crash loop: %d starts in last %s", len(recent), maxCrashesWindow)
	}
	return ""
}

func bumpStartCount(runDir string) {
	path := filepath.Join(runDir, "dpid.start_count")
	var n int64
	b, err := runfs.ReadRegular(path, 128)
	if err == nil {
		n, err = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		if err != nil || n < 0 || n == math.MaxInt64 {
			log.Print("WARN: invalid or exhausted DPID start counter")
			return
		}
	} else if !os.IsNotExist(err) {
		log.Printf("WARN: read DPID start counter: %v", err)
		return
	}
	if err := atomicWriteString(path, strconv.FormatInt(n+1, 10)); err != nil {
		log.Printf("WARN: persist DPID start counter: %v", err)
	}
}
