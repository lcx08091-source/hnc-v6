//go:build linux && hnc_kernel_vm

package main

import (
	"os"
	"strings"
	"testing"
)

// A private QEMU guest supplies a veth (w7), actual BPF programs and pins.
// The Go verifier only reads live kernel state. Android's Settings, guard
// sample and quota values are controlled fixtures, not device measurements.
func TestOffloadControllerIsolatedKernel(t *testing.T) {
	mode := os.Getenv("HNC_OFFLOAD_VM_MODE")
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil || mode == "" || !strings.Contains(string(cmdline), "rdinit=/init") {
		t.Skip("requires an isolated HNC kernel VM with w7")
	}
	const dir = "/data/local/hnc"
	env := realDPVerifyEnv(&server{hncDir: dir})
	const iface = "w7"
	b := dpInspectBPFMaps(env, iface, true, "", DataplaneOffloadGuard{})
	t.Logf("%s %+v", mode, b)
	switch mode {
	case "ingress":
		idx, err := nlIfaceIndexByName(iface)
		if err != nil {
			t.Fatal(err)
		}
		rt, cl, _ := nlProbeKernelCapabilities(idx)
		if !rt || cl {
			t.Fatalf("plain ingress misclassified: rtnl=%v clsact=%v", rt, cl)
		}
	case "complete", "binding_mismatch", "egress_degraded":
		want := mode == "complete"
		reason := mode
		if want {
			reason = "ok"
		}
		if b.ClsactAttached != want || !b.ClsactCheckAvailable || b.ClsactReason != reason {
			t.Fatalf("report disagrees with live hook state for %s", mode)
		}
		if yes := defaultCheckClsactPinnedReady(dir, iface); yes != want {
			t.Fatalf("tier clsact=%v, want %v", yes, want)
		}
	case "0", "1", "2":
		want := mode == "1"
		if b.TetherLimitZeroed != want || !b.TetherLimitReadable {
			t.Fatalf("unexpected quota report for %s", mode)
		}
		if yes := defaultCheckOffloadControlled(dir, iface); yes != want {
			t.Fatalf("tier offload=%v, want %v", yes, want)
		}
		if want {
			idx, err := nlIfaceIndexByName(iface)
			if err != nil {
				t.Fatal(err)
			}
			rt, cl, fq := nlProbeKernelCapabilities(idx)
			if !rt || !cl || !fq {
				t.Fatalf("kernel lacks fixture prerequisites: rtnl=%v clsact=%v fq=%v", rt, cl, fq)
			}
			actor := NewDataplaneActor()
			defer actor.Close()
			probeDataplaneTierOnActor(actor, dir, iface)
			status := actor.Status()
			t.Logf("real classifier without EDT: %+v", status)
			if status.ActiveTier != DataplaneTierNativeNetlink || status.EDTReady || status.ProbeStale ||
				!status.OffloadControlled || !status.ClsactBPFReady || !status.SchFQAvailable || !status.RTNetlinkReady || status.ProbedIfindex != idx {
				t.Fatal("bound marking BPF and fq must not be reported as an EDT scheduler")
			}
		}
	default:
		t.Fatalf("unknown HNC_OFFLOAD_VM_MODE=%s", mode)
	}
}
