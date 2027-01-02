//go:build !linux && !android

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 离线编解码和规则预览沿用公共实现。内核交互不可用，脚本回退沿用原有平台约定。
var errNetlinkUnsupportedOS = errors.New("rtnetlink dataplane is only supported on linux/android")

func nlIfaceIndexByName(_ string) (int, error) {
	return 0, errNetlinkUnsupportedOS
}

func nlEnsureHTBRoot(_ int, _ uint16, _ uint64) error {
	return errNetlinkUnsupportedOS
}

func nlEnsureHTBRootWithDir(_ string, _ int, _ uint16, _ uint64) error {
	return errNetlinkUnsupportedOS
}
func nlVerifyOwnedHTBRootOnSocket(_ string, _, _ int) error {
	return errNetlinkUnsupportedOS
}
func nlApplyOwnedBatchOnSocket(_ string, _ int, _ [][]byte) (int, error) {
	return 0, errNetlinkUnsupportedOS
}

func nlUpsertDeviceHTB(_ int, _ uint16, _, _ uint64, _, _, _, _, _ uint32, _ string, _ bool) error {
	return errNetlinkUnsupportedOS
}

func nlDeleteDeviceHTB(_ string, _ int, _ uint16, _, _ uint32) error {
	return errNetlinkUnsupportedOS
}

func nlDumpHTBClassStats(_ int) (map[string]HTBClassStat, error) {
	return nil, errNetlinkUnsupportedOS
}

func liveDeviceIPv6(_ string, _ []string, _, _ []fwDevSnapshot) (map[string][]string, error) {
	return nil, errNetlinkUnsupportedOS
}

func applyDeviceFirewallAtomic(hncDir, _, mac, _ string, mid int, enableMark, enableBlock bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("applyDeviceFirewallAtomic: invalid mac %q", mac)
	}
	if _, err := os.Stat(filepath.Join(hncDir, "bin", "apply_device_rule.sh")); err != nil {
		return errNetlinkUnsupportedOS
	}
	if enableBlock {
		if rc, out := runBin(hncDir, "apply_device_rule.sh", "bl_add", mac); rc != 0 {
			return fmt.Errorf("apply_device_rule.sh bl_add rc=%d: %s", rc, strings.TrimSpace(out))
		}
		return nil
	}
	if enableMark && mid > 0 {
		if rc, out := runBin(hncDir, "apply_device_rule.sh", "alloc_mid", mac); rc != 0 {
			return fmt.Errorf("apply_device_rule.sh alloc_mid rc=%d: %s", rc, strings.TrimSpace(out))
		}
		return nil
	}
	if rc, out := runBin(hncDir, "apply_device_rule.sh", "clear", mac); rc != 0 {
		return fmt.Errorf("apply_device_rule.sh clear rc=%d: %s", rc, strings.TrimSpace(out))
	}
	return nil
}

func (*delayChange) ratesAlreadyDefault() bool {
	return false
}

func tryNativeRuleSet(_, _, _, _ string) (string, bool) {
	return "", false
}

func tryNativeRuleClear(_, _ string) bool {
	return false
}

// tryNativeRuleSetEx / tryNativeRuleClearEx 非 Linux 平台: 原生路径不可用, 交给调用方回退 Shell。
func tryNativeLimit(_, _, _, _ string, _ limitWrite) limitNativeResult { return limitNativeResult{} }
func markLimitRepair(_ string) error                                   { return errNetlinkUnsupportedOS }

func tryNativeRuleSetEx(_, _, _, _ string) limitNativeResult {
	return limitNativeResult{}
}

func tryNativeRuleClearEx(_, _ string) limitNativeResult {
	return limitNativeResult{}
}

// verifyDeviceLimitApplied 非 Linux 平台读不回内核 → 不凭空报错。
func verifyDeviceLimitApplied(_, _, _, _ string, _ ...scriptLimitPath) (bool, string) {
	return true, ""
}

// finalizeDataplaneRestore / resolveIfaceIndexForRestore 非 Linux 平台: 无法读写内核队列。
func finalizeDataplaneRestore(_ *server, _, _ string, _ int) restoreFinalizeResult {
	return restoreFinalizeResult{
		Status: actionStatusUnsupported,
		Detail: "native dataplane unavailable on this platform; nothing replayed",
	}
}

func verifyRootShaperReadbackInDir(_, _ string, _ int, _ ArbiterSnapshot, _ ...map[string]int) (error, bool) {
	return nil, true
}

func resolveIfaceIndexForRestore(string) (int, error) {
	return 0, errors.New("resolveIfaceIndexForRestore: unsupported on this platform")
}

func tryNativeBlacklistSet(_, _ string, _ bool) bool {
	return false
}

// tryNativeBlacklistSetEx 非 Linux 平台: 原生路径不可用, 交给调用方回退 Shell。
func tryNativeBlacklistSetEx(_, _ string, _ bool) blNativeResult {
	return blNativeResult{}
}

// ifaceHasIPv6AddrFn / nlResolveRestoreBinFn: 非 Linux 平台无法读 /proc, 也找不到 iptables。
var (
	ifaceHasIPv6AddrFn    = func(string) (bool, bool) { return false, false }
	nlResolveRestoreBinFn = func(string) string { return "" }
)

// fwV6Needed 非 Linux 平台无法确认 IPv6 状态 → 按「需要保护」处理(保守)。
func fwV6Needed(string) (bool, string) { return true, "" }

// readbackDeviceBlockVerdict 非 Linux 平台读不回内核 → known=false(unknown)。
func readbackDeviceBlockVerdict(string) (fwBlockVerdict, fwBlockVerdict, bool, bool) {
	return fwBlockVerdict{}, fwBlockVerdict{}, false, false
}

var nativeIptCmdRunner = func(_ string, _ ...string) (string, error) { return "", errNetlinkUnsupportedOS }

func syncNativeDataplaneSideEffects(hncDir, _ string) {
	if nativeBPFDirPath != "" {
		if _, err := os.Stat(nativeBPFDirPath); err == nil {
			if _, sErr := os.Stat(filepath.Join(hncDir, "bin", "hnc_clsact_sync.sh")); sErr == nil {
				_, _ = runBin(hncDir, "hnc_clsact_sync.sh")
			}
		}
	}
	markAppLimitsDirtyIfNeeded(hncDir)
}

func readPschedTickInUsec() float64 {
	return pschedDefaultTickUsec
}

var nativePipeRestoreExecFn = func(_ string, _ []string, _ []byte, _ time.Duration) error {
	return errNetlinkUnsupportedOS
}

func openRTNetlinkSocket() (int, error) {
	return -1, errNetlinkUnsupportedOS
}

func nlCloseSocket(_ int) {}

func rtnlSendAndWaitAck(_ int, _ []byte, _ uint32) error {
	return errNetlinkUnsupportedOS
}

func isIgnorableDelErr(err error) bool {
	return err == nil
}

func resolveIptablesRestoreBin(_ string) string {
	return ""
}

func nlEnsureHTBRootOnSocket(_ globalShaperProfile, _ int, _ int, _ uint16, _ uint64) error {
	return errNetlinkUnsupportedOS
}

func reconcileHTBBudget(_ htbShaperRequest, _ int, _ func(bool) error) error {
	return errors.New("tc: HTB child shaping requires Linux")
}

func nlSendBatchWithCompatFallback(_ int, _ [][]byte, _ bool) (int, error) {
	return 0, errNetlinkUnsupportedOS
}

func (limitDevicePorts) neighbors() map[string]pendingLimitNeighbor { return nil }

func applyOwnedLANFastlaneOnSocket(_ string, _, _ int, _ [][]byte) error {
	return errNetlinkUnsupportedOS
}

func nlSendVerifiedBatch(_ int, _ [][]byte, _ bool) (int, error) {
	return 0, errNetlinkUnsupportedOS
}

func nlApplyBatchWithFWFallbackOnSocket(fd int, msgs [][]byte) (int, error) {
	return nlSendBatchWithCompatFallback(fd, msgs, false)
}

func nlProbeKernelCapabilities(_ int) (bool, bool, bool) {
	return false, false, false
}

func nativeIFBPathReady(_, _ int) bool { return false }

func nlDumpIngressFilterSummary(_ int) string {
	return ""
}

func dumpDefaultRouteIfindexesOS() (map[int]bool, error) {
	return nil, errNetlinkUnsupportedOS
}

func dpPidAlive(pid int) bool {
	return pid > 0
}

func applyNativeIngressPolice(_, _ string, _ int, _, _ string, _ uint64, _, _ uint32) error {
	return errNetlinkUnsupportedOS
}

func closeRTNetlinkSocket(_ int) {}

func sendConntrackDeleteNetlink(_ ScalpelTuple, _ uint32) error {
	return errNetlinkUnsupportedOS
}

func dumpNativeIPv6NeighborsOS(_ map[int]bool) (map[string][]net.IP, error) {
	return nil, errNetlinkUnsupportedOS
}

func dumpIPv6Candidates(_ map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
	return nil, errNetlinkUnsupportedOS
}

func cancelFirewallCompensation(_, _ string) {}
func storedBlacklistIntent(dir, mac string) (bool, error) {
	return rulesStore.IsBlacklisted(dir, mac), nil
}

func captureClearTarget(_, _ string) clearTarget { return clearTarget{} }
func checkClearedLimit(_, _ string, _ clearTarget, _ limitNativeResult) actionResp {
	return actionResp{OK: true, Status: actionStatusApplied, Detail: "limit cleared"}
}

func syncOwnedDeviceV6(_ string, _, _, _ int, _ []net.IP, _ bool) (int, error) {
	return 0, errNetlinkUnsupportedOS
}
func cleanupOwnedHTB(_, _ string, _, _ int, _ bool, _ map[uint16]bool, _ map[uint16]uint16) (int, error) {
	return 0, errNetlinkUnsupportedOS
}
func limitRootLive(_, _ string, _ int) bool                      { return false }
func limitIFBReady(_, _ int, _ bool) error                       { return errNetlinkUnsupportedOS }
func checkDevicePolice(_, _, _, _ string, _ int, _ uint64) error { return errNetlinkUnsupportedOS }
func restoreOwnedSubtree(_, _ string, _, _, _ int, _ bool, _ [][]byte, _ ...QoSDynamicRatios) (int, error) {
	return 0, errNetlinkUnsupportedOS
}
