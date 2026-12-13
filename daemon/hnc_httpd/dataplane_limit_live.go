package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Online=false 的记录是明确的拒绝证据；不能因旧 flat、存档地址或 IPv6 缓存而重新上线。
// IP 仅表示有唯一归属的当前 IPv4；确实在线的 IPv6-only 客户端可没有 IPv4。
type limitLiveDevice struct {
	IP     string
	Online bool
}

func freshDeviceListing(st os.FileInfo, now int64) bool {
	if st == nil || !st.Mode().IsRegular() {
		return false
	}
	age := now - st.ModTime().Unix()
	return age >= -5 && age <= activityOnlineWindow
}

func limitLiveFile(path string, now time.Time) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !freshDeviceListing(st, now.Unix()) {
		return nil, fmt.Errorf("%s: device snapshot expired or ahead of clock", filepath.Base(path))
	}
	b, _, err := readBackupRegular(path, 4<<20)
	if err != nil {
		return nil, err
	}
	latest, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, latest) || st.Size() != latest.Size() || !st.ModTime().Equal(latest.ModTime()) {
		return nil, errors.New("device snapshot changed while reading")
	}
	return b, nil
}

func validLimitDeviceIPv4(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4() && addr.IsGlobalUnicast() && addr.As4()[0] > 0 && addr.As4()[0] < 224
}

// devices.json 是 watchdog 的权威快照，只有旧模块未创建该文件时才读三列 flat。
// 缺失/损坏与有效空表有别。多 MAC 同时声明同一地址时均不采用，避免由遍历顺序决定限速对象。
func readLimitLiveDevices(dir, iface string, now time.Time) (map[string]limitLiveDevice, error) {
	if dir == "" || (iface != "" && !isValidHotspotIfaceName(iface)) {
		return nil, errors.New("invalid live device source")
	}
	live := make(map[string]limitLiveDevice)
	holder := make(map[string]string)
	record := func(mac, ip string, online bool) {
		if isSimMAC(mac) {
			return
		}
		if _, seen := live[mac]; seen {
			online = false
		}
		if online && ip != "" {
			if first, ok := holder[ip]; ok && first != mac {
				live[first] = limitLiveDevice{}
				online = false
			} else {
				holder[ip] = mac
			}
		}
		d := limitLiveDevice{}
		if online {
			d.IP, d.Online = ip, true
		}
		live[mac] = d
	}
	b, err := limitLiveFile(filepath.Join(dir, "data", "devices.json"), now)
	if os.IsNotExist(err) {
		flat, e := limitLiveFile(filepath.Join(dir, "run", "devices.flat"), now)
		if e != nil {
			return nil, e
		}
		for _, line := range strings.Split(string(flat), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			mac := strings.ToLower(fields[0])
			if len(fields) < 2 || len(fields) > 3 || !macRE.MatchString(mac) || !validLimitDeviceIPv4(fields[1]) {
				return nil, errors.New("invalid devices.flat record")
			}
			record(mac, fields[1], len(fields) == 2 || iface == "" || fields[2] == iface)
		}
		return live, nil
	}
	if err != nil {
		return nil, err
	}
	var raw map[string]map[string]any
	// v2 拒绝同名键和重复字段，不能用后一个 online 覆盖先前的离线证据。
	if err = json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("devices.json: %w", err)
	}
	if raw == nil {
		return nil, errors.New("devices.json: expected object")
	}
	for name, dev := range raw {
		mac := strings.ToLower(strings.TrimSpace(name))
		if !macRE.MatchString(mac) || dev == nil {
			return nil, errors.New("devices.json: invalid device entry")
		}
		if anyToRuleBool(dev["sim"]) {
			continue
		}
		ip := strings.TrimSpace(anyToRuleString(dev["ip"]))
		if ip == "-" {
			ip = ""
		}
		if v6, err := netip.ParseAddr(ip); err == nil && v6.Is6() && !v6.Is4In6() && v6.IsGlobalUnicast() {
			ip = ""
		}
		online := ip != "" && validLimitDeviceIPv4(ip)
		if val, ok := dev["online"]; ok {
			online = anyToRuleBool(val) && (ip == "" || online)
		}
		if id := strings.TrimSpace(anyToRuleString(dev["mac"])); id != "" && !strings.EqualFold(id, mac) {
			online = false
		}
		if actual := strings.TrimSpace(anyToRuleString(dev["iface"])); iface != "" && actual != "" && actual != iface {
			online = false
		}
		if raw, ok := dev["last_seen"]; ok {
			seen, valid := toInt64(raw)
			if !valid || seen <= 0 || seen > now.Unix()+5 || seen < now.Unix()-activityOnlineWindow {
				online = false
			}
		}
		record(mac, ip, online)
	}
	return live, nil
}

func readLiveDeviceIPv4Map(dir string) map[string]string {
	out := make(map[string]string)
	devices, err := readLimitLiveDevices(dir, readHotspotIfaceName(dir), time.Now())
	if err != nil {
		return out
	}
	for mac, d := range devices {
		if d.Online && d.IP != "" {
			out[mac] = d.IP
		}
	}
	return out
}
