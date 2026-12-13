package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// HTTP 写操作已在 actionMu 内串行化。脚本还会拿 tc_action.lock；
// 应用成功到持久化之间不长持文件锁，所以提交和补偿前均复核设备归属。
type delayChange struct {
	dir, iface, mac, ip string
	mid                 int
	newMID, unmarked    bool
	before              map[string]interface{}
	old                 delayTarget
	oldMode             string
}

func startDelayChange(dir, mac string) (*delayChange, actionResp) {
	mac = strings.ToLower(mac)
	if !macRE.MatchString(mac) || isProtectedMAC(dir, mac) {
		return nil, actionResp{Error: "bad params", Detail: "invalid or protected mac"}
	}
	dm, _, err := rulesStore.GetDeviceMap(dir, mac)
	if err != nil {
		return nil, actionResp{Error: "rules read failed", Detail: err.Error()}
	}
	d := &delayChange{dir: dir, mac: mac, before: dm}
	d.old, err = savedDelayTarget(dm)
	if err != nil {
		return nil, actionResp{Error: "rules read failed", Detail: err.Error()}
	}
	d.oldMode, _ = delayDeviceStatus(dir, mac, dm)
	if d.oldMode == "none" {
		d.oldMode = anyToRuleString(dm["delay_apply_mode"])
	}
	if v := strings.TrimSpace(anyToRuleString(dm["mark_id"])); v != "" && v != "0" {
		mid, ok := atoiClamp(v, 1, 99)
		if !ok {
			return nil, actionResp{Error: "mid invalid", Detail: "mark_id must be 1..99"}
		}
		d.mid = mid
	}
	return d, actionResp{}
}

func (d *delayChange) detectIface() actionResp {
	rc, out := runBin(d.dir, "device_detect.sh", "iface")
	if rc != 0 {
		return actionResp{Error: "iface detect failed", Detail: strings.TrimSpace(out)}
	}
	d.iface = strings.TrimSpace(out)
	if !isValidHotspotIfaceName(d.iface) {
		return actionResp{Error: "no hotspot iface", Detail: "热点接口不可用"}
	}
	d.refreshIP()
	return actionResp{}
}

func (d *delayChange) refreshIP() {
	d.ip = currentClientIPv4(d.dir, d.iface, d.mac)
}

func (d *delayChange) midString() string { return strconv.Itoa(d.mid) }

func (d *delayChange) iptables(action string) error {
	ip := d.ip
	if ip == "" {
		ip = "-"
	}
	if rc, out := runBin(d.dir, "iptables_manager.sh", action, ip, d.mac, d.midString()); rc != 0 {
		return fmt.Errorf("%s failed (rc=%d) %s", action, rc, strings.TrimSpace(out))
	}
	return nil
}

func (d *delayChange) allocate() actionResp {
	if d.mid > 0 {
		return actionResp{}
	}
	if !useNativeDataplane(d.dir) {
		rc, out := runBin(d.dir, "apply_device_rule.sh", "alloc_mid", d.mac)
		mid, valid := atoiClamp(strings.TrimSpace(out), 1, 99)
		if rc != 0 || !valid {
			return actionResp{Error: "mid assign failed", Detail: strings.TrimSpace(out)}
		}
		d.mid, d.newMID = mid, true
		return actionResp{}
	}
	mid, err := rulesStore.AllocMarkID(d.dir, d.mac)
	if err != nil {
		return actionResp{Error: "mid assign failed", Detail: err.Error()}
	}
	d.mid, d.newMID = mid, true
	err = applyDeviceFirewallAtomic(d.dir, d.iface, d.mac, d.ip, mid, true, rulesStore.IsBlacklisted(d.dir, d.mac))
	if err != nil {
		r := actionResp{Error: "mid assign failed", Detail: err.Error()}
		return d.releaseNew(r, false)
	}
	return actionResp{}
}

func (d *delayChange) stillOwns(dm map[string]interface{}) bool {
	t, err := savedDelayTarget(dm)
	return err == nil && t == d.old && anyToRuleInt(dm["mark_id"]) == d.mid
}

func (d *delayChange) writeFields(fields map[string]interface{}) error {
	if shouldDelegateJSONSetStub(d.dir) {
		// 明确禁用原生通道时也必须一次批量提交，禁止回落到逐字段写。
		if _, err := os.Stat(filepath.Join(d.dir, "bin", "json_set_batch.sh")); err != nil {
			return err
		}
		dm, _, err := rulesStore.GetDeviceMap(d.dir, d.mac)
		if err != nil {
			return err
		}
		if !d.stillOwns(dm) {
			return errors.New("设备配置已变化")
		}
		return rulesStore.SetDeviceBatch(d.dir, d.mac, fields)
	}
	return rulesStore.Mutate(d.dir, func(root map[string]interface{}) error {
		dm, _ := getOrEnsureDeviceEntryLocked(root, d.mac, true)
		if !d.stillOwns(dm) {
			return errors.New("设备配置已变化")
		}
		for key, v := range fields {
			dm[key] = v
		}
		return nil
	})
}

func (d *delayChange) save(t delayTarget, mode string) error {
	fields := map[string]interface{}{
		"delay_enabled": t.active(), "delay_ms": t.delay, "jitter_ms": t.jitter,
		"loss_pct": json.Number(t.lossString()), "delay_apply_mode": mode, "delay_pending_sync": false,
	}
	if d.unmarked {
		fields["mark_id"] = 0
	}
	return d.writeFields(fields)
}

func (d *delayChange) pending(r actionResp) actionResp {
	if d.mid > 0 {
		record := fmt.Sprintf("%s - %d %d %s pending\n", d.iface, d.old.delay, d.old.jitter, d.old.lossString())
		for path, value := range map[string]string{"tc_delay_" + d.midString(): record, "tc_restore_pending": ""} {
			if err := writeFileAtomicWithPerm(filepath.Join(d.dir, "run", path), []byte(value), 0600); err != nil {
				log.Printf("弱网恢复标志写入失败 %s: %v", path, err)
			}
		}
	}
	r.OK = false
	r.Detail += " 旧规则未能完整恢复，请重试。"
	return r.withStatus(actionStatusPartial).withStep("rollback", actionStepFailed)
}

// 只回收本次新建且无人共用的标记。不删除已被其他策略接管的类。
func (d *delayChange) releaseNew(r actionResp, removeClass bool) actionResp {
	if !d.newMID {
		return r
	}
	dm, ok, err := rulesStore.GetDeviceMap(d.dir, d.mac)
	if err != nil || !ok || !d.stillOwns(dm) ||
		anyToRuleBool(dm["limit_enabled"]) || deviceHasSecondaryQdiscOwner(d.dir, d.iface, d.mac, d.mid, dm) ||
		rulesStore.IsBlacklisted(d.dir, d.mac) {
		return d.pending(r)
	}
	if removeClass {
		if rc, out := runBin(d.dir, "tc_manager.sh", "remove", d.iface, d.midString()); rc != 0 || !delayRateCleared(out, false) {
			return d.pending(r)
		}
	}
	if d.iptables("unmark") != nil || d.writeFields(map[string]interface{}{"mark_id": 0}) != nil {
		return d.pending(r)
	}
	return r.withStep("rollback", actionStepCompensated)
}

func (d *delayChange) apply(t delayTarget) (int, string) {
	return runBin(d.dir, "tc_manager.sh", "set_delay", d.iface, d.midString(),
		strconv.Itoa(t.delay), strconv.Itoa(t.jitter), t.lossString(), d.ip, "strict")
}

// 旧目标仍归本 MAC 时才回放。部分恢复和收据丢失保留待同步标志，
// 无法证明写入前状态已复原时不向客户端宣称回滚成功。
func (d *delayChange) compensate(r actionResp) actionResp {
	r.Status = actionStatusFailed
	if d.newMID && !d.old.active() {
		return d.releaseNew(r, true)
	}
	dm, _, err := rulesStore.GetDeviceMap(d.dir, d.mac)
	if err != nil || !d.stillOwns(dm) {
		return d.pending(r)
	}
	d.refreshIP()
	if d.unmarked && d.iptables("mark") != nil {
		return d.pending(r)
	}
	rc, out := d.apply(d.old)
	mode, verified := delayReceipt(out)
	if rc != 0 || (d.old.active() && mode != "full" && !(mode == "egress_only" && d.oldMode == "egress_only")) ||
		(!d.old.active() && (mode != "none" || !verified)) {
		return d.pending(r)
	}
	if !d.old.active() && anyToRuleBool(dm["sqm_enabled"]) {
		if sqm := d.applySQM(true); !sqm.OK || sqm.Status == actionStatusPartial {
			return d.pending(r)
		}
	}
	return r.withStep("rollback", actionStepCompensated)
}

func (d *delayChange) failTC(kind string, rc int, out string) actionResp {
	r := delayTCFailure(kind, rc, out)
	if rc == 14 || rc == 124 || rc < 0 {
		return d.pending(r)
	}
	if strings.Contains(out, "DELAY_ROLLBACK=ok") {
		r = r.withStep("rollback", actionStepCompensated)
	}
	if d.newMID && rc != 13 {
		return d.releaseNew(r, rc != 11 && rc != 12 && rc != 66)
	}
	return r
}
