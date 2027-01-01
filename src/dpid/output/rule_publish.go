package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// RulepackStage 位于规则目录的同级，发布标记只有在三类文件全部落盘后才会移除。
const RulepackStage = ".dpi_rulepack_v1"

// CheckRulepackReady 防止 httpd 在交换途中退出时，读取到同一批次中的部分新文件。
func CheckRulepackReady(dir string) error {
	_, err := os.Lstat(filepath.Join(filepath.Dir(dir), RulepackStage, "pending"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("规则包事务尚未完成，等待恢复")
}

// 开机同步会更换整个 dpi_rules.d，因此锁住它不随交换而变的父目录。
// Shell 侧用同一目录的文件描述符 8。进程退出后内核负责释放。
func LockRuleDirectory(dir string) (func(), error) {
	etc := filepath.Dir(dir)
	if err := os.MkdirAll(etc, 0755); err != nil {
		return nil, err
	}
	release, err := lockRuleParent(etc, syscall.LOCK_EX)
	if err != nil {
		return nil, err
	}
	if err := recoverRuleDirectory(dir); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func lockRuleParent(etc string, mode int) (func(), error) {
	fd, err := syscall.Open(etc, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	release := func() { _ = syscall.Close(fd) }
	if err := syscall.Flock(fd, mode|syscall.LOCK_NB); err != nil {
		release()
		return nil, fmt.Errorf("DPI 规则正在更新，请稍后重试: %w", err)
	}
	return release, nil
}

// ReadRuleDirectory 在导出时固定目录，不能创建目录或代替写入端做中断恢复。
func ReadRuleDirectory(dir string) (func(), error) {
	etc := filepath.Dir(dir)
	release, err := lockRuleParent(etc, syscall.LOCK_SH)
	if os.IsNotExist(err) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		var items []os.DirEntry
		items, err = os.ReadDir(etc)
		for _, item := range items {
			if ok, _ := filepath.Match(".dpi_rules_sync.old.*", item.Name()); ok {
				err = errors.New("规则目录尚未恢复，请稍后导出")
				break
			}
		}
	} else if err == nil && !st.IsDir() {
		err = errors.New("DPI 规则目录类型无效")
	}
	if err == nil {
		err = CheckRulepackReady(dir)
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func recoverRuleDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if !info.IsDir() {
			return errors.New("DPI 规则目录类型无效")
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	etc := filepath.Dir(dir)
	items, err := os.ReadDir(etc)
	if err != nil {
		return err
	}
	old := ""
	for _, e := range items {
		if ok, _ := filepath.Match(".dpi_rules_sync.old.*", e.Name()); !ok {
			continue
		}
		if !e.IsDir() || old != "" {
			return errors.New("DPI 同步被中断，旧目录不唯一或类型无效，已保留现场")
		}
		old = filepath.Join(etc, e.Name())
	}
	if old != "" {
		if err := os.Rename(old, dir); err != nil {
			return fmt.Errorf("恢复 DPI 规则目录失败: %w", err)
		}
	}
	return nil
}

func loadGeneratedRules(dir, name string) (map[string]autoExpandedRule, error) {
	release, err := ReadRuleDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer release()
	out := make(map[string]autoExpandedRule)
	path := filepath.Join(dir, name)
	raw, err := readRuleSubset(path)
	if os.IsNotExist(err) {
		if _, statErr := os.Lstat(path); os.IsNotExist(statErr) {
			return out, nil
		}
	}
	if err != nil {
		return nil, err
	}
	var file autoExpandedFile
	if json.Unmarshal(raw, &file) != nil || file.Rules == nil {
		return nil, fmt.Errorf("%s 缺失规则列表或格式有误", name)
	}
	for _, rule := range file.Rules {
		var key string
		if name == autoPromotedOutFile {
			key = rule.Apex
		}
		if key == "" && len(rule.Suffixes) > 0 {
			key = rule.Suffixes[0]
		}
		if _, found := out[key]; found || key == "" {
			return nil, fmt.Errorf("%s 存在重复或空白规则", name)
		}
		out[key] = rule
	}
	return out, nil
}

func writeGeneratedRules(dir, name string, body []byte) error {
	if len(body) > RuleSubsetMaxBytes {
		var compact bytes.Buffer
		if json.Compact(&compact, body) != nil || compact.Len() > RuleSubsetMaxBytes {
			return errors.New("生成的规则超过 1 MiB，保留旧分包")
		}
		body = compact.Bytes()
	}
	release, err := LockRuleDirectory(dir)
	if err != nil {
		return err
	}
	defer release()
	dst := filepath.Join(dir, name)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	if err := atomicWrite(dst, body, 0644); err != nil {
		return fmt.Errorf("写入 %s: %w", dst, err)
	}
	return nil
}
