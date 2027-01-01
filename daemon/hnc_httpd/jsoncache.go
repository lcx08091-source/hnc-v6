package main

// jsonFileCache 在 /api/live 等热路径复用只读的 JSON 解码结果。
// 等长原地改写可能不改变文件时间和 inode，每次都须限长读取并核对完整内容。
// 缓存只保存摘要和解码结果，不额外常驻一份大型 DPI 快照。读失败时驱逐旧值。

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"hnc.io/dpid/runfs"
)

type jsonCacheEntry struct {
	cleanupRevision string
	exact           bool
	digest          [sha256.Size]byte
	size            int64
	val             interface{}
}

type jsonFileCache struct {
	mu      sync.Mutex
	entries map[string]jsonCacheEntry
}

var (
	jsonCacheRingMu  sync.Mutex
	jsonCacheRing    [64]*jsonFileCache
	jsonCacheRingPos int
)

func newJSONFileCache() *jsonFileCache {
	c := &jsonFileCache{entries: map[string]jsonCacheEntry{}}
	jsonCacheRingMu.Lock()
	jsonCacheRing[jsonCacheRingPos%len(jsonCacheRing)] = c
	jsonCacheRingPos++
	jsonCacheRingMu.Unlock()
	return c
}

// Invalidate 主动驱逐指定路径的缓存条目，同时清除只读内存快照。
func (c *jsonFileCache) Invalidate(path string) {
	if c == nil || path == "" {
		return
	}
	c.mu.Lock()
	delete(c.entries, path)
	c.mu.Unlock()
}

// invalidateJSONCaches 通知已创建的 jsonFileCache 实例立即失效指定文件路径。
// 锁序安全: 先拷贝非 nil 指针释放 jsonCacheRingMu, 再逐个获取叶子锁 c.mu。
func invalidateJSONCaches(path string) {
	if path == "" {
		return
	}
	var targets [64]*jsonFileCache
	n := 0
	jsonCacheRingMu.Lock()
	for _, c := range jsonCacheRing {
		if c != nil {
			targets[n] = c
			n++
		}
	}
	jsonCacheRingMu.Unlock()
	for i := 0; i < n; i++ {
		targets[i].Invalidate(path)
	}
}

// 状态时间、包数、接口代次只接受确切的整数。失败时也返回零，避免把截断的结果当成证据。
func evidenceInteger(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		if i := int64(n); float64(i) == n {
			return i, true
		}
	}
	return 0, false
}

func decodeCachedJSON(path string, data []byte) (any, error) {
	name := filepath.Base(path)
	dir := filepath.Base(filepath.Dir(path))
	if name == "device_names.json" && dir == "data" {
		// 查询与改名使用同一套键规范，坏表不能作为已清空备注的依据。
		names, err := decodeDeviceNames(data)
		if err != nil {
			return nil, err
		}
		out := make(map[string]any, len(names))
		for mac, label := range names {
			out[mac] = label
		}
		return out, nil
	}
	if ((name == "dpi_state.json" || name == "dpid.probe.json") && dir == "run") ||
		((name == "devices.json" || name == billingRules) && dir == "data") {
		// 设备、规则、采集和探测的嵌套字段也不能重复。展示与写入对同一文件应有相同结论。
		var state map[string]any
		if err := jsonv2.Unmarshal(data, &state); err != nil || state == nil {
			return nil, os.ErrInvalid
		}
		if name == billingRules {
			normalizeLegacyDeviceLimits(state)
		}
		return state, nil
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	if (name == "capabilities.json" || name == "qdisc_caps.json") && filepath.Base(filepath.Dir(path)) == "run" {
		if _, ok := v.(map[string]any); !ok {
			return nil, fmt.Errorf("invalid capability object: %s", name)
		}
	}
	return v, nil
}

// read 返回 path 解析后的 JSON。先核验文件类型，不能命中软链指向的同一 inode。
func (c *jsonFileCache) read(path string) (interface{}, error) {
	v, _, err := c.readSnapshot(path, false)
	return v, err
}

// 计费读者需要原始整数精度，以及与这些字节对应的同一份文件时间。
// 其余调用方继续使用原有 float64 类型，不能互相复用解码结果。
func (c *jsonFileCache) readSnapshot(path string, exact bool) (any, os.FileInfo, error) {
	return c.readSnapshotVersion(path, exact, nil)
}

// 离线清理确认必须与用户看到的规则来自同一次读取。在缓存未命中时只计算一次。
func (c *jsonFileCache) readSnapshotVersion(path string, exact bool, revision *string) (any, os.FileInfo, error) {
	if revision != nil {
		*revision = ""
	}
	limit := statusJSONLimit(path)
	st, err := statusFileInfo(path, limit)
	if err == nil {
		switch filepath.Base(path) {
		case "dpi_state.json", "ip_app_map.json", "dpi_ipname.json":
			if !runfs.ValidRegular(st) {
				err = os.ErrInvalid
			}
		}
	}
	if err != nil {
		c.Invalidate(path)
		return nil, nil, err
	}
	data, _, err := readRegularSnapshot(path, st, limit)
	if err == nil && int64(len(data)) != st.Size() {
		err = os.ErrInvalid
	}
	if err != nil {
		c.Invalidate(path)
		return nil, nil, err
	}
	var digest [sha256.Size]byte
	if c != nil {
		digest = sha256.Sum256(data)
		c.mu.Lock()
		e, ok := c.entries[path]
		c.mu.Unlock()
		if ok && e.exact == exact && e.size == st.Size() && e.digest == digest {
			if revision != nil {
				*revision = e.cleanupRevision
			}
			// 同内容也可能是新一轮采样，文件时间始终取自这次读取。
			return e.val, st, nil
		}
	}
	var v any
	if exact {
		if !jsontext.Value(data).IsValid() {
			c.Invalidate(path)
			return nil, nil, os.ErrInvalid
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		err = dec.Decode(&v)
	} else {
		v, err = decodeCachedJSON(path, data)
	}
	if err != nil {
		c.Invalidate(path)
		return nil, nil, err
	}
	var version string
	if !exact && filepath.Base(path) == billingRules {
		version = offlineRevision(data)
	}
	if c != nil {
		// 读取中发布了下一代时，可以返回完整旧快照但不再缓存。
		st2, err := statusFileInfo(path, limit)
		if err != nil {
			c.Invalidate(path)
			return nil, nil, err
		}
		if sameStatusFile(st, st2) {
			c.mu.Lock()
			c.entries[path] = jsonCacheEntry{
				digest: digest, size: st.Size(), val: v,
				exact: exact, cleanupRevision: version,
			}
			c.mu.Unlock()
		}
	}
	if revision != nil {
		*revision = version
	}
	return v, st, nil
}
