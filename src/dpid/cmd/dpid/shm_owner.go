package main

// macOwnedByClient 筛掉广播、多播、全零及 Android 隐私占位 MAC。
func macOwnedByClient(mac [6]byte) bool {
	return mac != ([6]byte{}) && mac[0]&1 == 0 && mac != ([6]byte{2, 0, 0, 0, 0, 0})
}

// 仅首次看到地址或租约变化才遍历受限的设备集合。旧报文不能把地址抢回。
// 调用方持有 t.mu。保留旧设备累计字节，不将其搬给新的租约持有人。
func (t *shmRuntimeTracker) bindIPv4Locked(d *shmDevEntry, ip [4]byte, now int64) {
	if ip == ([4]byte{}) || now < d.v4Seen {
		return
	}
	if d.ipv4 != ip {
		for _, prior := range t.devs {
			if prior != d && prior.ipv4 == ip {
				if prior.v4Seen > now {
					return
				}
				prior.ipv4 = [4]byte{}
				prior.v4Seen = 0
			}
		}
	}
	d.ipv4, d.v4Seen = ip, now
}

func (t *shmRuntimeTracker) bindIPv6Locked(d *shmDevEntry, ip [16]byte, now int64) {
	if ip == ([16]byte{}) {
		return
	}
	if d.ipv6s == nil {
		d.ipv6s = make(map[[16]byte]int64, 4)
	}
	if seen, exists := d.ipv6s[ip]; exists {
		if seen > now {
			return
		}
	} else {
		for _, prior := range t.devs {
			if prior == d {
				continue
			}
			if seen, ok := prior.ipv6s[ip]; ok {
				if seen > now {
					return
				}
				delete(prior.ipv6s, ip)
				if prior.ipv6 == ip {
					prior.ipv6 = prior.bestIPv6(now)
				}
			}
		}
		if len(d.ipv6s) >= shmMaxIPv6PerDev {
			var oldest [16]byte
			for addr, ts := range d.ipv6s {
				if oldest == ([16]byte{}) || ts < d.ipv6s[oldest] {
					oldest = addr
				}
			}
			delete(d.ipv6s, oldest)
			if d.ipv6 == oldest {
				d.ipv6 = [16]byte{}
			}
		}
	}
	d.ipv6s[ip] = now
	if !isLinkLocalV6Bytes(ip) || d.ipv6 == ([16]byte{}) || now-d.ipv6s[d.ipv6] > shmOnlineWindowSec {
		d.ipv6 = ip
	}
}

func (d *shmDevEntry) bestIPv6(now int64) (best [16]byte) {
	for ip, ts := range d.ipv6s {
		if now-ts > shmOnlineWindowSec || ts > now+5 {
			continue
		}
		if best == ([16]byte{}) ||
			isLinkLocalV6Bytes(best) && !isLinkLocalV6Bytes(ip) ||
			isLinkLocalV6Bytes(best) == isLinkLocalV6Bytes(ip) && ts > d.ipv6s[best] {
			best = ip
		}
	}
	return best
}
