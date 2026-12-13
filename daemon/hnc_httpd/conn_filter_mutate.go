package main

import (
	"encoding/json"
	"net"
	"slices"
	"strings"
	"time"
)

// 来源只由内部调用点写入，不从 /api/action 的 label 或其他参数推断。
// 旧版缺少来源时，跨模块撤销不能认领手动项。
const (
	ownerLeash = "update_leash"
	ownerLeak  = "leakguard"
)

func newConnItem(mac, kind, value, label string, add bool) (connBlock, actionResp) {
	it := connBlock{MAC: strings.ToLower(strings.TrimSpace(mac)), Kind: strings.TrimSpace(kind), Value: strings.ToLower(strings.TrimSpace(value)), Label: strings.TrimSpace(label), Ts: time.Now().Unix()}
	if !validMAC(it.MAC) || isSimMAC(it.MAC) {
		return it, filterRejected("bad params", "invalid mac")
	}
	switch it.Kind {
	case "ip":
		ip := net.ParseIP(it.Value)
		if ip == nil {
			return it, filterRejected("bad params", "invalid ip")
		}
		if add && (isPrivateIP(it.Value) || isNonExpandableBlockIP(it.Value)) {
			return it, filterRejected("bad params", "不能封锁局域网或保留地址")
		}
		it.Value = ip.String()
	case "domain":
		it.Value = strings.TrimSuffix(strings.TrimPrefix(it.Value, "*."), ".")
		if !domainRe.MatchString(it.Value) || len(it.Value) > 253 {
			return it, filterRejected("bad params", "invalid domain")
		}
	default:
		return it, filterRejected("bad params", "kind must be domain|ip")
	}
	if len([]rune(it.Label)) > 40 {
		it.Label = string([]rune(it.Label)[:40])
	}
	return it, actionResp{OK: true}
}

func (it connBlock) sameTarget(other connBlock) bool {
	return it.MAC == other.MAC && it.Kind == other.Kind && it.Value == other.Value
}

func (f *connBlockFile) add(it connBlock) (bool, actionResp) {
	for _, cur := range f.Items {
		if it.sameTarget(cur) {
			return false, actionResp{OK: true, Detail: "已经封锁过了"}
		}
	}
	if len(f.Items) >= connBlockMaxItems {
		return false, filterRejected("too many", "封锁项已达上限 200")
	}
	f.Items = append(f.Items, it)
	return true, actionResp{OK: true}
}

type connEdit func(*connBlockFile) actionResp

// 同一份配置只给引发同步失败的那次删除保留重试资格。
// 其他 MAC、类别或连接目标的缺项仍返回 not found，不能借此消费前次回执。
func (x *connSources) acceptFilterEdit(prev filterSync, key string, r actionResp) bool {
	if !r.OK && !(r.Error == "not found" && key != "" && key == prev.RetryDelete && prev.State != "" && prev.State != actionStepVerified && prev.Source == x.digest()) {
		return false
	}
	x.retryDelete = key
	return true
}

// 接受整批内存修改后只提交一次。读改写均在同一把跨进程锁内，执行脚本前释放。
// 失败后重试同一添加/删除仍会重新应用，不能只凭 JSON 中已有/已无目标就提示成功。
func (s *server) editConnBlocks(edit connEdit) actionResp {
	return s.editConnBlocksKey("", edit)
}

func (s *server) editConnBlocksKey(key string, edit connEdit) actionResp {
	connBlockMu.Lock()
	defer connBlockMu.Unlock()
	dir := s.hncDir
	unlock, err := acquireCrossProcJSONLock(dir)
	if err != nil {
		return filterRejected("write failed", err.Error())
	}
	prev := lastFilterSync(dir, connSyncFile)
	x, err := s.readConnSources(prev)
	if err != nil {
		unlock()
		return filterRejected("read failed", err.Error())
	}
	before := slices.Clone(x.blocks.Items)
	result := edit(&x.blocks)
	if !x.acceptFilterEdit(prev, key, result) {
		unlock()
		return result
	}
	changed := !slices.Equal(before, x.blocks.Items)
	if changed {
		b, err := json.MarshalIndent(x.blocks, "", "  ")
		if err == nil {
			err = commitFilterConfig(dir, connBlocksPath(dir), x.blockData, b)
		}
		if err != nil {
			unlock()
			return filterRejected("write failed", err.Error())
		}
		x.blockData = b
		s.filterSeen.Or(seenConnBlocks)
	}
	unlock()
	force := changed || prev.State != "" && prev.State != actionStepVerified
	r := s.syncConnFilters(x, prev, force)
	if r.stepState("config") == actionStepVerified {
		s.refreshDNSTKBlocklist(time.Now())
	}
	if r.OK && r.Detail == "" && !changed {
		r.Detail = result.Detail
	}
	return r
}

func actionConnBlockAdd(s *server, p map[string]string) actionResp {
	it, r := newConnItem(p["mac"], p["kind"], p["value"], p["label"], true)
	if !r.OK {
		return r
	}
	return s.editConnBlocks(func(f *connBlockFile) actionResp {
		// 用户重新声明同一封锁后，不再允许自动撤销通过旧来源或旧撤销 ID 解封。
		for i, cur := range f.Items {
			if it.sameTarget(cur) && (cur.Owner == ownerLeash || cur.Owner == ownerLeak) {
				f.Items[i] = it
				return actionResp{OK: true}
			}
		}
		_, result := f.add(it)
		return result
	})
}

func actionConnBlockDel(s *server, p map[string]string) actionResp {
	it, r := newConnItem(p["mac"], p["kind"], p["value"], "", false)
	if !r.OK {
		return r
	}
	key := filterDigest([]byte(it.MAC), []byte(it.Kind), []byte(it.Value))
	return s.editConnBlocksKey(key, func(f *connBlockFile) actionResp {
		before := len(f.Items)
		f.Items = slices.DeleteFunc(f.Items, it.sameTarget)
		if len(f.Items) == before {
			return filterRejected("not found", "")
		}
		return actionResp{OK: true}
	})
}
