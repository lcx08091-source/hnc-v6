package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// 只在持有 tc_action.lock 时操作。与 tc_manager.sh 的 --repairs 一致。
// 先落槽位身份，再改防火墙或叶子。异常退出后由看门狗按当时有效的配置重放。
// 上次未完成的记录即使属于同一设备，也可能涉及另一接口，不能直接覆盖。
type limitRepairTicket struct {
	path     string
	owner    string
	file     os.FileInfo
	previous bool
}

func limitRepairPath(dir string, mid int) string {
	return filepath.Join(dir, "run", fmt.Sprintf("tc_limit_repair_%d", mid))
}

// 只读检查原有记录，离线预设和无热点清除也要核对，不创建新票。
func inspectLimitRepair(dir, mac string, mid int) (limitRepairTicket, error) {
	var ticket limitRepairTicket
	mac = strings.ToLower(mac)
	if mid < 1 || mid > 99 || !macRE.MatchString(mac) {
		return ticket, errors.New("限速槽位无效")
	}
	ticket.path = limitRepairPath(dir, mid)
	ticket.owner = fmt.Sprintf("%s %d\n", mac, mid)
	if info, err := os.Lstat(ticket.path); !os.IsNotExist(err) {
		if err != nil {
			return ticket, err
		}
		ticket.file, ticket.previous = info, true
		return ticket, ticket.check()
	}
	return ticket, nil
}

// 弱网和 SQM 首次操作失败也会留下同格式的记录。仅已生效的设备限速
// 可以原号重试，读回新速率不能证明无策略编号上的旧叶子已撤销。
func canRetryDeviceLimit(dm map[string]any) bool {
	if anyToRuleBool(dm["limit_pending_sync"]) {
		return false
	}
	if !anyToRuleBool(dm["limit_enabled"]) {
		return legacyDeviceLimit(dm)
	}
	down, okD := storedLimitRate(dm["down_mbps"])
	up, okU := storedLimitRate(dm["up_mbps"])
	return okD && okU && (down != "0" || up != "0")
}

func beginLimitRepair(dir, mac string, mid int) (limitRepairTicket, error) {
	ticket, err := inspectLimitRepair(dir, mac, mid)
	if err != nil || ticket.previous {
		return ticket, err
	}
	if err := writeFileAtomicWithPerm(ticket.path, []byte(ticket.owner), 0600); err != nil {
		return ticket, err
	}
	info, err := os.Lstat(ticket.path)
	if err != nil {
		return ticket, err
	}
	ticket.file = info
	return ticket, ticket.check()
}

func (t limitRepairTicket) check() error {
	info, err := os.Lstat(t.path)
	if err != nil {
		return err
	}
	if !os.SameFile(t.file, info) {
		return errors.New("限速恢复记录已换代")
	}
	raw, _, err := readRegularSnapshot(t.path, info, 64)
	if err != nil {
		return err
	}
	if string(raw) != t.owner {
		return errors.New("限速恢复记录归属已变化")
	}
	return nil
}

// 多个下游可能复用同一个设备编号。只在手动或预设同步时检查，发现其他
// 下游的归属记录时，写入前即交给能逐口核实的 tc_manager.sh。
func hasAdditionalLimitLink(dir, iface string, idx, ifb, mid int) (bool, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "run"))
	if err != nil {
		return false, err
	}
	cid := "." + classIDStringForMid(mid)
	down := fmt.Sprintf("%s.%d%s", iface, idx, cid)
	up := fmt.Sprintf("ifb0.%d%s", ifb, cid)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, cid) {
			continue
		}
		for _, prefix := range []string{"tc_class_owned_", "tc_police_"} {
			target, ok := strings.CutPrefix(name, prefix)
			if !ok || target == down || prefix == "tc_class_owned_" && ifb > 0 && target == up {
				continue
			}
			return true, nil
		}
	}
	return false, nil
}

// 仅在期望状态与实际队列均已核验，或原状态已核验恢复后，回收本代记录。
func (t limitRepairTicket) complete(res *limitNativeResult) {
	if res.PendingRepair || !res.Verified || (!res.OK && !res.Compensated) {
		return
	}
	if t.previous && !res.OK {
		// 本次补偿只证明回到了重试前的状态，不能证明前一次已经恢复。
		res.PendingRepair = true
		return
	}
	err := t.check()
	if err == nil {
		err = os.Remove(t.path)
	}
	if err == nil {
		return
	}
	res.OK = false
	res.PendingRepair = true
	res.mark("repair", actionStepFailed)
	res.VerifyErr = "恢复记录未能确认撤销: " + err.Error()
}
