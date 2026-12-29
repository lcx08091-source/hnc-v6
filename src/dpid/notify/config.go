// Package notify 负责本机通知。检测器仍负责生成站内事件，投递策略只影响状态栏。
package notify

import (
	"crypto/sha256"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"hnc.io/dpid/runfs"
)

type Config struct {
	Enabled    bool   `json:"enabled"`
	Mode       string `json:"mode"`
	Unknown    bool   `json:"unknown"`
	Anomaly    bool   `json:"anomaly"`
	Quota      bool   `json:"quota"`
	Online     bool   `json:"online"`
	Offline    bool   `json:"offline"`
	Network    bool   `json:"network"`
	Security   bool   `json:"security"`
	QuietStart int    `json:"quiet_start"`
	QuietEnd   int    `json:"quiet_end"`
}

func Defaults() Config {
	return Config{Enabled: true, Mode: "auto", Unknown: true, Anomaly: true, Quota: true, Security: true, QuietStart: 23, QuietEnd: 7}
}

var errInvalid = errors.New("invalid notification preferences")
var ErrConflict = errors.New("notification preferences changed")

// 全量替换。拒绝遗漏、重复、未知字段和 null，避免旧页面无意关闭新选项。
func DecodeConfig(b []byte) (Config, error) {
	var c Config
	var fields map[string]jsontext.Value
	if len(b) > 4096 || json.Unmarshal(b, &c, json.RejectUnknownMembers(true)) != nil ||
		json.Unmarshal(b, &fields) != nil || len(fields) != 11 {
		return Config{}, errInvalid
	}
	for _, v := range fields {
		if v.Kind() == 'n' {
			return Config{}, errInvalid
		}
	}
	if (c.Mode != "auto" && c.Mode != "shell" && c.Mode != "root") ||
		c.QuietStart < 0 || c.QuietStart > 23 || c.QuietEnd < 0 || c.QuietEnd > 23 {
		return Config{}, errInvalid
	}
	return c, nil
}

func checkedPath(dir, sub, name string) (string, error) {
	parent := filepath.Join(dir, sub)
	st, err := os.Lstat(parent)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", errors.New("invalid notification directory")
	}
	return filepath.Join(parent, name), nil
}

func Load(dir string) (Config, string, error) {
	path, err := checkedPath(dir, "data", "notifications.json")
	if err != nil {
		return Config{}, "", err
	}
	b, err := runfs.ReadPublished(path, 4096)
	if os.IsNotExist(err) {
		return Defaults(), "default", nil
	}
	if err != nil {
		return Config{}, "", err
	}
	c, err := DecodeConfig(b)
	if err != nil {
		return Config{}, "", err
	}
	return c, fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// Save 在 httpd 的跨进程配置锁内调用。发布前再核实文件身份，返回回读的版本。
func Save(dir, revision string, c Config) (string, error) {
	path, err := checkedPath(dir, "data", "notifications.json")
	if err != nil {
		return "", err
	}
	old, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	_, prev, err := Load(dir)
	if err != nil {
		return "", err
	}
	if prev != revision {
		return "", ErrConflict
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	if _, err = DecodeConfig(b); err != nil {
		return "", err
	}
	if _, err = runfs.PublishSnapshot(path, b, 0600, old); err != nil {
		return "", err
	}
	back, rev, err := Load(dir)
	if err != nil {
		return "", err
	}
	if back != c {
		return "", ErrConflict
	}
	return rev, nil
}
