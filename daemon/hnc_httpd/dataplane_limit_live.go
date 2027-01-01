package main

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// 没有 IPv4 但仍可核实 NDP 时单独标记。明确离线、跨口、过期及冲突记录不允许回填。
// IP 仅表示有唯一归属的当前 IPv4；确实在线的 IPv6-only 客户端可没有 IPv4。
type limitLiveDevice struct {
	IP        string
	Iface     string // 多口同时核验时唯一匹配的受管接口
	Online    bool
	CheckIPv6 bool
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

func readLimitLiveDevices(dir, iface string, now time.Time) (map[string]limitLiveDevice, error) {
	return readLimitLiveDevicesForPorts(dir, []string{iface}, now)
}

func readLimitLiveDevicesForPorts(dir string, ifaces []string, now time.Time) (map[string]limitLiveDevice, error) {
	if len(ifaces) == 0 {
		return nil, errors.New("invalid live device source")
	}
	for _, name := range ifaces {
		if (len(ifaces) > 1 || name != "") && !isValidHotspotIfaceName(name) {
			return nil, errors.New("invalid live device source")
		}
	}
	rows, err := readLimitDeviceRows(dir, now)
	if err != nil {
		return nil, err
	}
	return rows.forPorts(ifaces), nil
}

// 全量恢复在接口协调前校验一份快照，确认本轮受管口之后再判断地址归属。
type limitDeviceRows []limitDeviceRow

type limitDeviceRow struct {
	mac string
	limitLiveDevice
}

func (rows limitDeviceRows) forPorts(ifaces []string) map[string]limitLiveDevice {
	live := make(map[string]limitLiveDevice, len(rows))
	holder := make(map[string]string)
	for _, row := range rows {
		mac, d := row.mac, row.limitLiveDevice
		if d.Iface != "" && ifaces[0] != "" && !slices.Contains(ifaces, d.Iface) {
			live[mac] = limitLiveDevice{}
			continue
		}
		if len(ifaces) == 1 {
			d.Iface = ""
			d.CheckIPv6 = d.CheckIPv6 && ifaces[0] != ""
		}
		if d.IP != "" {
			if first, ok := holder[d.IP]; ok {
				live[first] = limitLiveDevice{}
				d = limitLiveDevice{}
			} else {
				holder[d.IP] = mac
			}
		}
		// 即使同一 MAC 重复出现，每行的地址仍可能与其他设备冲突。
		if _, seen := live[mac]; seen {
			d = limitLiveDevice{}
		} else if len(ifaces) > 1 && d.Iface == "" && d.Online {
			// 旧表未标接口时只能等候独立的邻居证据，不能猜测地址归属。
			d = limitLiveDevice{CheckIPv6: true}
		}
		live[mac] = d
	}
	return live
}

// devices.json 是 watchdog 的权威快照，只有旧模块未创建该文件时才读三列 flat。
// 缺失/损坏与有效空表有别。多 MAC 同时声明同一地址时均不采用，避免由遍历顺序决定限速对象。
func readLimitDeviceRows(dir string, now time.Time) (limitDeviceRows, error) {
	if dir == "" {
		return nil, errors.New("invalid live device source")
	}
	var rows limitDeviceRows
	record := func(mac, ip, iface string, online, checkIPv6 bool) {
		d := limitLiveDevice{}
		if !isSimMAC(mac) && (online || checkIPv6) {
			d = limitLiveDevice{IP: ip, Iface: iface, Online: online, CheckIPv6: checkIPv6}
		}
		rows = append(rows, limitDeviceRow{mac, d})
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
			var iface string
			if len(fields) == 3 {
				iface = fields[2]
			}
			record(mac, fields[1], iface, true, false)
		}
		return rows, nil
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
			record(mac, "", "", false, false)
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
		val, explicit := dev["online"]
		checkIPv6 := !explicit && ip == ""
		if explicit {
			online = anyToRuleBool(val) && (ip == "" || online)
		}
		if id := strings.TrimSpace(anyToRuleString(dev["mac"])); id != "" && !strings.EqualFold(id, mac) {
			online, checkIPv6 = false, false
		}
		iface := strings.TrimSpace(anyToRuleString(dev["iface"]))
		if raw, ok := dev["last_seen"]; ok {
			seen, valid := toInt64(raw)
			if !valid || seen <= 0 || seen > now.Unix()+5 || seen < now.Unix()-activityOnlineWindow {
				online, checkIPv6 = false, false
			}
		}
		record(mac, ip, iface, online, checkIPv6)
	}
	return rows, nil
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
