package main

import (
	"net/http"
	"slices"
	"strings"
	"time"
)

func (s *server) lockFilterWrite(w http.ResponseWriter, r *http.Request, allowRollback bool) bool {
	if !s.lockActionForHTTP(w, r) {
		return false
	}
	budget := 90 * time.Second
	if allowRollback {
		budget = 180 * time.Second
	}
	if !setActionWriteBudget(w, budget) {
		s.actionMu.Unlock()
		return false
	}
	return true
}

// 每个目标只在配置中出现一次。暂停更新只能撤销本模块实际创建的条目，
// 不凭域名分组、用户可编辑的 label 或曾经暂停过的会话认领规则。
func isLeashBlock(it connBlock) bool {
	return it.Owner == ownerLeash && it.Source == "" && it.OwnerID == ""
}

// session_key 和单列设备、主机同时出现时必须指向同一会话。
// 不把非法 MAC 归一成空字符串后匹配全部设备，也不接受全热点占位 MAC。
func parseLeashSelector(rawMAC, rawHost, rawKey string, partial bool) (mac, kind, value string, ok bool) {
	mac = canonMAC(rawMAC)
	if rawMAC != "" && mac == "" {
		return
	}
	if rawHost != "" {
		var valid bool
		kind, value, valid = normalizeBlockTarget(rawHost)
		if !valid {
			return
		}
	}
	if rawKey != "" {
		a, b, found := strings.Cut(strings.TrimSpace(rawKey), "|")
		m := canonMAC(a)
		k, v, valid := normalizeBlockTarget(b)
		if !found || m == "" || !valid || mac != "" && mac != m || value != "" && canonicalUpdateHostGroup(value, "") != canonicalUpdateHostGroup(v, "") {
			return
		}
		mac = m
		if value == "" {
			kind, value = k, v
		}
	}
	if mac == allHotspotMAC || mac == "ff:ff:ff:ff:ff:ff" || isSimMAC(mac) {
		return
	}
	ok = mac != "" && value != "" || partial && (mac != "" || value != "")
	return
}

func (s *server) changeUpdatePause(mac, kind, value string, pause bool) (actionResp, []string) {
	item, r := newConnItem(mac, kind, value, "UpdateLeash 暂停更新", pause)
	if !r.OK {
		return r, nil
	}
	item.Owner = ownerLeash
	changed := []string{}
	result := s.editConnBlocks(func(f *connBlockFile) actionResp {
		if !pause {
			// 会话列表展示规范化主机名。按该主机恢复时也要找到原先暂停的具体子域名。
			// 具体子域名请求不能扩大到其余兄弟项。
			group := canonicalUpdateHostGroup(value, "")
			sameGroup := func(cur connBlock) bool {
				return cur.MAC == mac && cur.Kind == kind && canonicalUpdateHostGroup(cur.Value, "") == group
			}
			for _, cur := range f.Items {
				if sameGroup(cur) && (!isLeashBlock(cur) || value != group && value != cur.Value) {
					return filterRejected("conflict", "同组存在其他来源或目标的封锁，已保留原规则")
				}
			}
			f.Items = slices.DeleteFunc(f.Items, func(cur connBlock) bool {
				if !sameGroup(cur) {
					return false
				}
				changed = append(changed, cur.Value)
				return true
			})
			return actionResp{OK: true}
		}
		for _, cur := range f.Items {
			if !item.sameTarget(cur) {
				continue
			}
			if !isLeashBlock(cur) {
				return filterRejected("conflict", "此目标另有手动或旧版封锁，已保留原规则")
			}
			return actionResp{OK: true}
		}
		added, result := f.add(item)
		if added {
			changed = append(changed, item.Value)
		}
		return result
	})
	return result, changed
}

type leakFilterBatch struct {
	before, after []connBlock
	count         int
	also          string
	result        actionResp
}

// 一次提交全部 MAC 与关联 IP，只有本次实际新增的项携带本次撤销 ID。
// 不通过再次枚举同名 IP 来决定该删除什么，否则会删除其他用户的手动封锁。
func (b *leakFilterBatch) apply(s *server, act, kind, value, also, id string, macs []string) actionResp {
	b.result = s.editConnBlocks(func(f *connBlockFile) actionResp {
		b.before = slices.Clone(f.Items)
		selected := make(map[string]bool, len(macs))
		for _, mac := range macs {
			selected[strings.ToLower(mac)] = true
		}
		if act == "block" {
			for _, mac := range macs {
				main, r := newConnItem(mac, kind, value, "LeakGuard 反制", true)
				if !r.OK {
					return r
				}
				main.Owner, main.OwnerID = ownerLeak, id
				for _, cur := range f.Items {
					if cur.sameTarget(main) && cur.Owner != ownerLeak {
						return filterRejected("conflict", "目标已有手动或旧版封锁，已保留原规则")
					}
				}
				if added, r := f.add(main); !r.OK {
					return r
				} else if added {
					b.count++
				}
				if also != "" {
					ip, r := newConnItem(mac, "ip", also, "LeakGuard 反制", true)
					if !r.OK {
						return r
					}
					ip.Owner, ip.OwnerID = ownerLeak, id
					if added, r := f.add(ip); !r.OK {
						return r
					} else if added {
						b.also = ip.Value
					}
				}
			}
		} else {
			owned := make(map[string]bool)
			for _, cur := range f.Items {
				if !selected[cur.MAC] || cur.Kind != kind || cur.Value != value {
					continue
				}
				if cur.Owner != ownerLeak || cur.OwnerID == "" {
					return filterRejected("conflict", "目标存在其他来源或旧版封锁，已保留原规则")
				}
				if act != "undo" || cur.OwnerID == id {
					owned[cur.OwnerID] = true
				}
			}
			f.Items = slices.DeleteFunc(f.Items, func(it connBlock) bool {
				if !selected[it.MAC] || it.Owner != ownerLeak || it.OwnerID == "" {
					return false
				}
				if act == "undo" {
					if it.OwnerID != id {
						return false
					}
				} else if !owned[it.OwnerID] {
					return false
				}
				if it.Kind == kind && it.Value == value {
					b.count++
					return true
				}
				if kind == "domain" && it.Kind == "ip" && (act != "undo" || it.Value == also) {
					b.also = it.Value
					b.count++
					return true
				}
				return false
			})
		}
		b.after = slices.Clone(f.Items)
		return actionResp{OK: true}
	})
	return b.result
}

func (b *leakFilterBatch) rollback(s *server, w http.ResponseWriter) bool {
	if slices.Equal(b.before, b.after) {
		return true
	}
	r := s.editConnBlocks(func(f *connBlockFile) actionResp {
		if !slices.Equal(f.Items, b.after) {
			return filterRejected("conflict", "热点封锁已变化，保留后续修改")
		}
		f.Items = slices.Clone(b.before)
		return actionResp{OK: true}
	})
	if !r.OK || r.Status == actionStatusPendingSync {
		r.OK = false
		r.Error = "hotspot rollback incomplete"
		r.Detail = "本机规则应用失败，热点规则回滚未核实。" + r.Detail
		writeActionResp(w, http.StatusInternalServerError, r.withStatus(actionStatusPartial))
		return false
	}
	return true
}
