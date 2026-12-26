package main

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"
)

// 看门狗按 MAC 读取本机备注。清除自定义名称后，设备恢复自动识别。
const deviceNamesRelPath = "data/device_names.json"

// 串行执行读改写，避免两个页面同时为不同设备改名时丢掉另一项。
var deviceNamesWriteMu sync.Mutex

func actionDeviceRename(hncDir string, p map[string]string) actionResp {
	mac := normalizeMAC(p["mac"])
	if mac == "" {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac format, expected aa:bb:cc:dd:ee:ff"}
	}
	name := strings.TrimSpace(p["name"])
	if !validDeviceName(name) {
		return actionResp{OK: false, Error: "bad params", Detail: "name must be 1-32 printable chars, or empty to clear"}
	}

	path := filepath.Join(hncDir, deviceNamesRelPath)

	deviceNamesWriteMu.Lock()
	defer deviceNamesWriteMu.Unlock()

	names, err := loadDeviceNames(path)
	if err != nil {
		return actionResp{OK: false, Error: "read failed", Detail: err.Error()}
	}

	if name == "" {
		if _, existed := names[mac]; !existed {
			return actionResp{OK: true, Detail: "no manual name set; nothing to clear"}
		}
		delete(names, mac)
	} else {
		names[mac] = name
	}

	if err := saveDeviceNames(path, names); err != nil {
		return actionResp{OK: false, Error: "write failed", Detail: err.Error()}
	}
	invalidateJSONCaches(path)

	if name == "" {
		return actionResp{OK: true, Detail: fmt.Sprintf("cleared name for %s", mac)}
	}
	return actionResp{OK: true, Detail: fmt.Sprintf("set %s -> %q", mac, name)}
}

// 首次使用及旧版留下的零字节文件都允许新增备注。
func loadDeviceNames(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) || (err == nil && len(data) == 0) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeDeviceNames(data)
}

// 旧备份中的 MAC 可能是大写。必须在查询、改名或合并前统一键名，
// 否则保存时才转为小写会让旧值和新值按随机遍历顺序互相覆盖。
func decodeDeviceNames(data []byte) (map[string]string, error) {
	var entries map[string]*string
	if err := jsonv2.Unmarshal(data, &entries); err != nil || entries == nil {
		return nil, errors.New("device_names.json 格式错误，已保留原文件")
	}
	names := make(map[string]string, len(entries))
	for key, value := range entries {
		mac := normalizeMAC(key)
		if mac == "" || value == nil {
			return nil, errors.New("设备备注中的 MAC 或名称无效，已保留原文件")
		}
		if _, exists := names[mac]; exists {
			return nil, errors.New("同一 MAC 有多条设备备注，请先核对原文件")
		}
		names[mac] = *value
	}
	return names, nil
}

// 直接写入已规范化的键，保留旧版读取器需要的紧凑格式。
func encodeDeviceNames(names map[string]string) ([]byte, error) {
	for mac := range names {
		if mac == "" || mac != normalizeMAC(mac) {
			return nil, errors.New("设备备注的 MAC 格式不一致")
		}
	}
	return json.Marshal(names)
}

func saveDeviceNames(path string, m map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := encodeDeviceNames(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

// normalizeMAC validates and canonicalizes a MAC address to lowercase
// colon-separated 17-char form. Returns "" on any parse failure.
func normalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	// Accept aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff
	if len(s) != 17 {
		return ""
	}
	out := []byte(s)
	for i, c := range out {
		switch i {
		case 2, 5, 8, 11, 14:
			if c != ':' && c != '-' {
				return ""
			}
			out[i] = ':'
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return ""
			}
		}
	}
	return string(out)
}

// validDeviceName: empty (clear) is OK; otherwise 1-32 printable UTF-8 runes,
// rejecting control chars (<0x20, 0x7f), double quotes, and backslashes while preserving '/'.
func validDeviceName(s string) bool {
	if s == "" {
		return true // empty = clear
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 32 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}
