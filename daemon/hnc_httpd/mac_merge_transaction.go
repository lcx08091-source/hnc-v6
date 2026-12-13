package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

// 配置可能在网络脚本执行期间被外部管理器更新。保存前和回退前
// 均要求仍是自己核对过的完整版本，不能把第三方的新修改当作空文件。
type mergeWrite struct {
	before  fileSnap
	written []byte
}

func (m mergeWrite) undo(dir string) error {
	if m.before.path == "" {
		return nil
	}
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	cur, err := filterConfigBytes(dir, m.before.path, false)
	if err != nil {
		return err
	}
	if bytes.Equal(cur, m.before.data) {
		return nil
	}
	if !bytes.Equal(cur, m.written) {
		return errors.New("迁移后配置已变化，未覆盖新版本")
	}
	if err := m.before.restore(); err != nil {
		return err
	}
	cur, err = filterConfigBytes(dir, m.before.path, m.before.existed)
	if err != nil || !bytes.Equal(cur, m.before.data) {
		return errors.New("回退配置读回失败")
	}
	return nil
}

func writeMergeConfig(dir, path string, previous *[]byte, value any) (mergeWrite, error) {
	var marker mergeWrite
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return marker, err
	}
	switch path {
	case appControlsPath(dir):
		_, err = decodeAppControls(b)
	case connBlocksPath(dir):
		_, err = decodeConnBlocks(b)
	case filepath.Join(dir, deviceNamesRelPath):
		// C 侧热点守护进程也读取设备名称，沿用紧凑无空格的历史格式。
		names, ok := value.(map[string]string)
		if !ok {
			return marker, errors.New("设备名称格式错误")
		}
		normalized := make(map[string]string, len(names))
		for k, v := range names {
			key := strings.ToLower(strings.TrimSpace(k))
			if _, dup := normalized[key]; dup {
				return marker, errors.New("设备名称重复")
			}
			normalized[key] = v
		}
		b, err = json.Marshal(normalized)
	case identOverridePath(dir):
		if _, ok := value.(map[string]map[string]any); !ok {
			return marker, errors.New("设备识别纠正格式错误")
		}
	default:
		return marker, errors.New("不支持的迁移目标")
	}
	if err != nil {
		return marker, err
	}
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return marker, err
	}
	defer unlock()
	before, err := mergeSnapshot(path)
	if err != nil {
		return marker, err
	}
	if before.existed != (*previous != nil) || !bytes.Equal(before.data, *previous) {
		return marker, errors.New("迁移前配置已变化，已保留原件")
	}
	marker = mergeWrite{before: before, written: b}
	if err := commitFilterConfig(dir, path, *previous, b); err != nil {
		return marker, err
	}
	*previous = b
	return marker, nil
}
