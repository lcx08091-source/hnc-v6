package main

import "time"

// 只有完整连接表才证明未出现的五元组已经结束。单纯重算与读取失败都没有这个含义。
type leashFlowSample struct {
	rows []UpdateFlowInput
	// 已入表但没有可用设备归属的连接也能证明旧计数基线仍然存活。
	present map[string]bool
	issue   string
}

// 同一分片可以暂时缺少域名、计数或不再满足单向下载比例。
// 计数基线保留到确认断开，标记只跟随当前合格的端点。
type leashFragment struct {
	down     uint64
	missing  bool
	endpoint leashEndpoint
}

func (sess *UpdateLeashSession) expired(now time.Time, idle time.Duration) bool {
	base := sess.updatedTime
	if base.IsZero() {
		base = time.Unix(sess.UpdatedAt, 0)
	}
	return now.Sub(base) >= idle
}

func (e *updateLeashEngine) expireSessionsLocked(now time.Time) {
	for key, sess := range e.sessions {
		if !e.pausedSet[key] && sess.expired(now, e.effectiveIdleExpire()) {
			delete(e.sessions, key)
			delete(e.bypassedSet, key)
		}
	}
}

// 只跟踪已有分片是否仍在表中，不为本机流量和无关终端另建整份连接索引。
func (e *updateLeashEngine) trackedKeysLocked() map[string]bool {
	tracked := make(map[string]bool)
	for _, s := range e.sessions {
		for key := range s.fragments {
			tracked[key] = false
		}
	}
	return tracked
}

func (e *updateLeashEngine) mergeSampleLocked(now time.Time, sample leashFlowSample) {
	if sample.rows == nil && sample.issue == "" {
		return
	}
	e.sampleError = sample.issue
	if sample.present == nil {
		sample.present = e.trackedKeysLocked()
	}
	qualified := make(map[string]map[string]int)
	for i, fl := range sample.rows {
		fk := fl.FlowKey
		if fk == "" {
			fk = fl.Proto + "|" + fl.SrcIP + "|" + fl.DstIP
		}
		if _, tracked := sample.present[fk]; tracked {
			sample.present[fk] = true
		}
		mac := canonMAC(fl.MAC)
		if mac == "" {
			continue
		}
		matched, vendor := e.matchUpdateTargetLocked(fl.DstHost, fl.AppID)
		if !matched || fl.UpBytes > fl.DownBytes/4 {
			continue
		}
		host := canonicalUpdateHostGroup(fl.DstHost, fl.DstIP)
		if host == "" {
			continue
		}
		key := mac + "|" + host
		if qualified[key] == nil {
			qualified[key] = make(map[string]int)
			sess := e.sessions[key]
			if sess == nil {
				sess = &UpdateLeashSession{SessionKey: key, MAC: mac, DstHost: host, VendorLabel: vendor, FirstSeen: now.Unix()}
				e.sessions[key] = sess
			}
			sess.SrcIP, sess.DstIP = fl.SrcIP, fl.DstIP
			sess.UpdatedAt, sess.updatedTime = now.Unix(), now
		}
		qualified[key][fk] = i
	}
	for key, sess := range e.sessions {
		rows := qualified[key]
		sess.UpBytes, sess.DownBps = 0, 0
		sess.RateAvailable = len(rows) > 0 && sample.issue == ""
		if len(rows) > 0 && sess.fragments == nil {
			sess.fragments = make(map[string]leashFragment)
		}
		for fk, index := range rows {
			fl := sample.rows[index]
			frag := sess.fragments[fk]
			frag.endpoint = leashEndpoint{fl.SrcIP, fl.DstIP}
			if !fl.CountersMissing {
				// 只加相对上次可信读数的增量。回退表示新的计数周期。
				delta := fl.DownBytes
				if fl.DownBytes >= frag.down {
					delta -= frag.down
				} else if frag.missing {
					sess.historyGap = true
				}
				sess.DownBytes += delta
				frag.down = fl.DownBytes
				sess.measured = true
				sess.UpBytes += fl.UpBytes
				sess.DownBps += fl.DownBps
			}
			frag.missing = fl.CountersMissing
			if fl.CountersMissing || fl.RateMissing {
				sess.RateAvailable = false
			}
			sess.fragments[fk] = frag
		}

		// 遍历全部旧组，完整空表也要立刻撤销双栈标记。部分表未提及的分片留待后续确认。
		sess.endpoints = nil
		gap := sample.issue != ""
		for fk, frag := range sess.fragments {
			if _, ok := rows[fk]; !ok {
				if !sample.present[fk] && sample.issue == "" {
					sess.historyGap = sess.historyGap || frag.missing
					delete(sess.fragments, fk)
					continue
				}
				if sample.present[fk] {
					frag.endpoint = leashEndpoint{}
					sess.fragments[fk] = frag
				}
			}
			gap = gap || frag.missing
			if frag.endpoint != (leashEndpoint{}) {
				sess.endpoints = append(sess.endpoints, frag.endpoint)
			}
		}
		switch {
		case !sess.measured:
			sess.Accounting = "unavailable"
		case gap || sess.historyGap:
			sess.Accounting = "partial"
		default:
			sess.Accounting = "available"
		}
	}
}
