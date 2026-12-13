package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"
)

// 两个输入必须各自完整。解码失败时保留上次的内核与 DNS 规则，
// 不让 json.Unmarshal 写入的半截切片参与下一次读改写。
type connSources struct {
	blocks             connBlockFile
	apps               appControlsFile
	blockData, appData []byte
}

func decodeConnBlocks(b []byte) (connBlockFile, error) {
	var f connBlockFile
	if b == nil {
		return f, nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil || obj["items"] == nil || json.Unmarshal(obj["items"], &f.Items) != nil || len(f.Items) > connBlockMaxItems {
		return connBlockFile{}, errors.New("连接封锁配置损坏")
	}
	for i := range f.Items {
		it := &f.Items[i]
		it.MAC = strings.ToLower(it.MAC)
		if !validMAC(it.MAC) {
			return connBlockFile{}, errors.New("封锁设备地址无效")
		}
		switch it.Kind {
		case "domain":
			it.Value = strings.TrimSuffix(strings.ToLower(it.Value), ".")
			if !domainRe.MatchString(it.Value) || len(it.Value) > 253 {
				return connBlockFile{}, errors.New("封锁域名无效")
			}
		case "ip":
			ip := net.ParseIP(it.Value)
			if ip == nil {
				return connBlockFile{}, errors.New("封锁 IP 无效")
			}
			it.Value = ip.String()
		default:
			return connBlockFile{}, errors.New("封锁项类型无效")
		}
	}
	return f, nil
}
func decodeAppControls(b []byte) (appControlsFile, error) {
	var f appControlsFile
	if b == nil {
		return f, nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(b, &obj) != nil || (obj["category_blocks"] == nil && obj["time_limits"] == nil) ||
		json.Unmarshal(b, &f) != nil || len(f.TimeLimits) > appCtlMaxLimits || len(f.CategoryBlocks) > appCtlMaxCatBlocks {
		return appControlsFile{}, errors.New("应用控制配置损坏")
	}
	for i := range f.TimeLimits {
		l := &f.TimeLimits[i]
		l.MAC = strings.ToLower(l.MAC)
		if !validMAC(l.MAC) || !validCtlID(l.AppID) || l.Minutes < 1 || l.Minutes > appTimeMaxMinutes {
			return appControlsFile{}, errors.New("应用时长规则无效")
		}
	}
	for i := range f.CategoryBlocks {
		c := &f.CategoryBlocks[i]
		c.MAC = strings.ToLower(c.MAC)
		if !validMAC(c.MAC) || !validCtlID(c.Category) {
			return appControlsFile{}, errors.New("应用类别规则无效")
		}
	}
	return f, nil
}

func readConnSources(dir string, prev filterSync) (connSources, error) {
	var x connSources
	var err error
	x.blockData, err = filterConfigBytes(dir, connBlocksPath(dir), prev.HadConfig)
	if err != nil {
		return x, err
	}
	x.blocks, err = decodeConnBlocks(x.blockData)
	if err != nil {
		return x, err
	}
	x.appData, err = filterConfigBytes(dir, appControlsPath(dir), prev.HadApps)
	if err != nil {
		return x, err
	}
	x.apps, err = decodeAppControls(x.appData)
	return x, err
}
func (x connSources) unchanged(dir string) bool {
	b, err := filterConfigBytes(dir, connBlocksPath(dir), x.blockData != nil)
	if err != nil || !bytes.Equal(b, x.blockData) {
		return false
	}
	a, err := filterConfigBytes(dir, appControlsPath(dir), x.appData != nil)
	return err == nil && bytes.Equal(a, x.appData)
}

func (x connSources) digest() string { return filterDigest(x.blockData, x.appData) }

func (s *server) effectiveBlocks(x connSources, now time.Time) connBlockFile {
	f := connBlockFile{Items: make([]connBlock, 0, len(x.blocks.Items))}
	for _, it := range x.blocks.Items {
		if !dpiCtlSkipMAC(it.MAC) {
			f.Items = append(f.Items, it)
		}
	}
	if len(x.apps.TimeLimits) > 0 || len(x.apps.CategoryBlocks) > 0 {
		for _, it := range s.connBlockDerivedFrom(x.apps, aliasUsedKeys(s.hncDir, appTimeUsedToday(now)), now) {
			if !dpiCtlSkipMAC(it.MAC) {
				f.Items = append(f.Items, it)
			}
		}
	}
	return f
}

func (s *server) blocksForAPI(mac string, now time.Time) ([]connBlock, bool, bool) {
	prev := lastFilterSync(s.hncDir, connSyncFile)
	x, err := readConnSources(s.hncDir, prev)
	if err != nil {
		return nil, false, true
	}
	var out []connBlock
	for _, it := range s.effectiveBlocks(x, now).Items {
		if it.MAC == mac {
			out = append(out, it)
		}
	}
	pending := prev.State != "" && (prev.State != actionStepVerified || prev.Source != x.digest()) || prev.State == "" && len(out) > 0
	return out, true, pending
}
