//go:build linux || android

package main

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 只读 v6_sync.sh 的已提交快照。单向限速事务不刷新时间戳，也不代替
// 实时归属检查。occupied 必须包含整张邻居表中的地址（包括归属冲突）。
func limitV6Grace(dir, iface, mac string, idx, ifb, mid int, live []string, occupied map[string]bool) ([]string, error) {
	return limitV6GraceAt(dir, iface, mac, idx, ifb, mid, live, occupied, int64(bootUptime()/time.Second))
}

func limitV6GraceAt(dir, iface, mac string, idx, ifb, mid int, live []string, occupied map[string]bool, now int64) ([]string, error) {
	mac = strings.ToLower(mac)
	if dir == "" || !macRE.MatchString(mac) || !isValidHotspotIfaceName(iface) || mid < 1 || mid > 99 || idx <= 0 || ifb < 0 || idx == ifb {
		return nil, errors.New("IPv6 宽限快照归属无效")
	}
	grace, err := strconv.ParseUint(cmp.Or(os.Getenv("HNC_V6_GRACE"), "300"), 10, 63)
	if err != nil {
		return nil, errors.New("IPv6 宽限时间无效")
	}
	limit, err := strconv.ParseUint(cmp.Or(os.Getenv("HNC_V6_MAX_ADDRS"), strconv.Itoa(v6IPv6MaxAddrs)), 10, 16)
	if err != nil || limit < 1 || limit > 256 {
		return nil, errors.New("IPv6 地址上限无效")
	}
	seen := make(map[string]bool)
	var out []string
	for _, addr := range live {
		ip := net.ParseIP(addr)
		if !isSubtreeGlobalOrULAIPv6(ip) {
			return nil, errors.New("设备实时 IPv6 地址无效")
		}
		key := ip.String()
		if !seen[key] {
			if len(out) == int(limit) {
				return nil, fmt.Errorf("设备实时 IPv6 地址超过 %d 个，无法全量核验", limit)
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	slices.Sort(out)
	if grace == 0 || occupied == nil || len(out) == int(limit) {
		return out, nil
	}

	run := filepath.Join(dir, "run")
	snapDir := filepath.Join(run, "v6")
	for _, path := range []string{run, snapDir} {
		if err := backupDirCheck(path, false); err != nil {
			if os.IsNotExist(err) {
				return out, nil
			}
			return nil, err
		}
	}
	// 最长 256 行，每行 39 字符地址、空格、19 位单调秒和换行，另留头部。
	raw, _, err := readBackupRegular(filepath.Join(snapDir, mac), 16<<10)
	if os.IsNotExist(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	header, rows, _ := strings.Cut(string(raw), "\n")
	// 纯上行的下行设备类不存在，ifindex=0 不能证明热点仍为同一代。
	// 历史无索引快照和任一方向换代的快照都不能授权补回旧 /128。
	both := fmt.Sprintf("#hnc_v6 iface=%s mark=%d ing=1 ifindex=%d ifbindex=%d", iface, mid, idx, ifb)
	up := fmt.Sprintf("#hnc_v6 iface=%s mark=%d ing=1 ifindex=0 ifbindex=%d apindex=%d", iface, mid, ifb, idx)
	// 纯下行快照没有该设备的 IFB 类。只接受同代热点口及明确的零上行索引。
	down := fmt.Sprintf("#hnc_v6 iface=%s mark=%d ing=0 ifindex=%d ifbindex=0", iface, mid, idx)
	if header != down && (ifb == 0 || header != both && header != up) {
		return out, nil
	}

	// 与 v6_merge 一致，实时地址优先，剩余名额取最近见到的地址。
	// 快照中的时间戳永远不能覆盖换主或重复认领的实时证据。
	last := make(map[string]int64)
	var candidates []string
	for line := range strings.Lines(rows) {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errors.New("IPv6 宽限快照记录无效")
		}
		ip := net.ParseIP(fields[0])
		ts, err := strconv.ParseUint(fields[1], 10, 63)
		if err != nil || !isSubtreeGlobalOrULAIPv6(ip) {
			return nil, errors.New("IPv6 宽限快照地址或时间无效")
		}
		key, stamp := ip.String(), int64(ts)
		if seen[key] || occupied[key] || stamp > now || now-stamp >= int64(grace) {
			continue
		}
		if _, ok := last[key]; !ok {
			candidates = append(candidates, key)
		}
		last[key] = max(last[key], stamp)
	}
	slices.SortFunc(candidates, func(a, b string) int {
		return cmp.Or(cmp.Compare(last[b], last[a]), strings.Compare(a, b))
	})
	out = append(out, candidates[:min(len(candidates), int(limit)-len(out))]...)
	slices.Sort(out)
	return out, nil
}
