package main

// 只在采纳该 MAC 的记录后选择标签。合并视图有同名 ID 时，
// 真实记录优先，不能因模拟顺序或 map 遍历顺序而改变。
func (d *appUsageDay) useLabel(meta map[string]appUsageMeta, id string, sim bool) {
	if !sim {
		meta[id] = d.Apps[id]
	} else if _, exists := meta[id]; !exists {
		meta[id] = d.simApps[id]
	}
}

type usageTotals struct {
	up, dn, simUp, simDn uint64
}

func (a *usageTotals) add(v [2]uint64, sim bool) {
	a.up += v[0]
	a.dn += v[1]
	if sim {
		a.simUp += v[0]
		a.simDn += v[1]
	}
}

// 与 app_time 一致，纯模拟标 sim，混合行只标贡献量，关闭模拟时省略。
func (a usageTotals) mark(row map[string]any) map[string]any {
	if a.simUp != 0 || a.simDn != 0 {
		row["sim_included"] = true
		row["sim_up"], row["sim_down"] = a.simUp, a.simDn
		if a.up == a.simUp && a.dn == a.simDn {
			row["sim"] = true
		}
	}
	return row
}
