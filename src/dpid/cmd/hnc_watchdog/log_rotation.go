package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"hnc.io/dpid/runfs"
)

const logHardLimit = 4 * logMaxBytes

// 所有常驻写者都持有 O_APPEND 句柄，轮转只能在原 inode 上截断。
// 无论成功或失败，均在放开日志锁后报告，避免递归加锁。
func rotateLogIfBig() {
	logMu.Lock()
	rotated, err := rotateLogLocked(wdLogPath)
	logMu.Unlock()
	if err != nil {
		logf("看门狗日志轮转失败：%v", err)
	} else if rotated {
		logf("log rotated via copytruncate (>%d bytes)", logMaxBytes)
	}
}

func rotateLogLocked(path string) (bool, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !runfs.ValidRegular(st) {
		return false, errors.New("看门狗日志类型无效")
	}
	if st.Size() < logMaxBytes {
		return false, nil
	}

	tail, err := runfs.ReadRegularTail(path, st, logHardLimit)
	if err != nil {
		return false, err
	}
	// 同目录独占临时文件写入、同步、关闭成功后才替换 .1。
	backupErr := checkRuntimeTarget(path + ".1")
	if backupErr == nil {
		backupErr = wdWriteAtomic(path+".1", tail, 0644)
	}
	if backupErr != nil && st.Size() < logHardLimit {
		return false, backupErr
	}
	f, err := openWDLog(path, os.O_RDWR)
	if err != nil {
		return false, errors.Join(backupErr, err)
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || !runfs.StillSource(path, st) {
		return false, errors.Join(backupErr, errors.New("轮转期间日志已变化"), f.Close())
	}
	if backupErr == nil {
		err = errors.Join(f.Truncate(0), f.Close())
		return err == nil, err
	}
	// 仅在硬上限才降级。先把最新尾段写到前部，原始尾段在确认
	// 新副本完整之前始终保留。若连一个字节也写不了则原样等待重试。
	err = retainLogTail(f, tail[len(tail)-logMaxBytes/2:])
	return false, errors.Join(fmt.Errorf("备份未更新：%w", backupErr), err, f.Close())
}

func retainLogTail(f *os.File, tail []byte) (err error) {
	// 降级也可能短写。截断前若未能保留新末行，回写被覆盖的原文件头。
	head := make([]byte, len(tail))
	if _, err := f.ReadAt(head, 0); err != nil {
		return err
	}
	// ReadAt 不改变新句柄的零偏移，Write 在失败时一并返回已写长度。
	n, err := f.Write(tail)
	defer func(changed int) {
		if err != nil && changed > 0 {
			_, restoreErr := f.WriteAt(head[:changed], 0)
			err = errors.Join(err, restoreErr, f.Sync())
		}
	}(n)
	if n > 0 && n < len(tail) {
		// 短写时按刚刚可写的长度保留最新部分，不能留下尾段的前半截。
		start := len(tail) - n
		// 若已知末行也放不下，不再截短原文件，等待空间恢复后重试。
		last := bytes.LastIndexByte(bytes.TrimRight(tail, "\r\n"), '\n') + 1
		if last > 0 && start > last || len(bytes.TrimSpace(tail[start:])) == 0 {
			return errors.Join(err, io.ErrShortWrite)
		}
		tail = tail[start:]
		n, err = f.WriteAt(tail, 0)
	}
	if err != nil {
		return err
	}
	if n != len(tail) {
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Truncate(int64(n))
}
