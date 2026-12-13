package main

import (
	"encoding/json"
	"path/filepath"
)

// rc30.12.30 (P2.11): merged from hotfix16_9_capability_gate.go.
// 内核能力检测结果读取层. 跟 middleware.go 的 loopback secret 检查思路类似,
// 都是从 run/ 下读权威信号. 独立成 capability.go 而非塞进 middleware.go,
// 因为这跟鉴权无关, 是 tc/iptables 能力门控.
//
// readCapabilityBool: 通用 capability reader.
//   - Unknown (文件缺/解析失败/字段缺) 保留 legacy 行为 (返回 true 默认放行)
//   - 显式 false 是权威信号, 让写 actions 快速失败而不是卡在 shell/tc 路径

// 与内核分级和入口降级共用同一大小限制。能力文件缺失时仍按未知处理，
// 实际写入与成功判定由后续探测和回读负责。
func readRuntimeCapabilities(hncDir string) ([]byte, error) {
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "capabilities.json"), 1<<20)
	return b, err
}

func readCapabilityBool(hncDir, key string) (bool, bool) {
	b, err := readRuntimeCapabilities(hncDir)
	if err != nil {
		return true, false
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return true, false
	}
	if v, ok := m[key].(bool); ok {
		return v, true
	}
	return true, false
}

func tcHTBSupported(hncDir string) (bool, bool) {
	return readCapabilityBool(hncDir, "tc_htb")
}

func tcNetemSupported(hncDir string) (bool, bool) {
	return readCapabilityBool(hncDir, "tc_netem")
}
