package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
	"hnc.io/dpid/safeexec"
)

// This transport has no setter for sys.usb.config or persistent USB functions.
// Only the framework's USB-specific start request is permitted.
func androidUSB(dir string) usbHardware {
	dex := filepath.Join(dir, "bin", "hnc_applabel.dex")
	trusted := func() bool {
		return runtime.GOOS == "android" && os.Geteuid() == 0 && usbDexOK(dex)
	}
	return usbHardware{
		supported: func() bool { return trusted() && readUSBCable("/sys") != usbUnknown },
		cable:     func() usbCable { return readUSBCable("/sys") },
		helper: func(ctx context.Context, verb string) string {
			if !trusted() || (verb != "probe" && verb != "start") {
				return "UNSUPPORTED"
			}
			timeout := 5 * time.Second
			if verb == "start" {
				timeout = 8 * time.Second
			}
			out, ok := usbCommand(ctx, timeout, 128, dex, "/system/bin/app_process", "/", "io.hnc.applabel.UsbTether", verb)
			if ok && ((verb == "probe" && out == "READY") || (verb == "start" && out == "REQUESTED")) {
				return out
			}
			switch out {
			case "UNSUPPORTED", "LOCKED", "DENIED", "BUSY", "DISCONNECTED", "FAILED":
				return out
			}
			return "UNCONFIRMED"
		},
		idle: func(ctx context.Context) bool {
			return usbIdle(func(name string) (string, bool) {
				return usbCommand(ctx, time.Second, 128, "", "/system/bin/getprop", name)
			})
		},
		tether: func(ctx context.Context) (string, bool) {
			dump, ok := usbCommand(ctx, 2*time.Second, 1<<20, "", "/system/bin/dumpsys", "tethering")
			if !ok {
				return "", false
			}
			return usbTetherState(dump)
		},
		link: func(iface string) int { return usbLinkIndex("/sys", iface) },
	}
}

// Both the requested and live function must be idle. A concurrent switch
// (for example adb -> mtp,adb) belongs to the user.
func usbIdle(read func(string) (string, bool)) bool {
	state, ok := read("sys.usb.state")
	if !ok || (state != "none" && state != "adb") {
		return false
	}
	config, ok := read("sys.usb.config")
	return ok && config == state
}

func usbDexOK(path string) bool {
	if !filepath.IsAbs(path) || strings.Contains(path, ":") {
		return false
	}
	for _, p := range []string{path, filepath.Dir(path), filepath.Dir(filepath.Dir(path))} {
		st, err := os.Lstat(p)
		if err != nil || st.Mode().Perm()&0022 != 0 {
			return false
		}
		stat, ok := st.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return false
		}
		if p == path {
			if !runfs.ValidRegular(st) || st.Size() == 0 {
				return false
			}
		} else if !st.IsDir() {
			return false
		}
	}
	return true
}

func usbCommand(parent context.Context, budget time.Duration, limit int, dex, program string, args ...string) (string, bool) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	cmd := safeexec.Harden(exec.CommandContext(ctx, program, args...), 250*time.Millisecond)
	cmd.Env = hubSanitizedAndroidEnv()
	if dex != "" {
		cmd.Env = append(cmd.Env, "CLASSPATH="+dex)
	}
	// Ignore stderr. Binder/ART diagnostics must not be mistaken for the
	// single-line helper protocol or copied to the web UI.
	out, overflow, err := safeexec.Capture(ctx, cmd, limit, false)
	if overflow || ctx.Err() != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), err == nil
}

func usbNode(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	b, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || len(b) > 128 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func usbLinkIndex(sys, iface string) int {
	if !hncUSBTetherRE.MatchString(iface) {
		return 0
	}
	base := filepath.Join(sys, "class/net", iface)
	idx := usbNode(filepath.Join(base, "ifindex"))
	n, err := strconv.Atoi(idx)
	if err != nil || n <= 0 || usbNode(filepath.Join(base, "operstate")) != "up" || usbNode(filepath.Join(base, "ifindex")) != idx {
		return 0
	}
	return n
}

// A physical USB signal and a data-role gadget signal are distinct. Power
// alone cannot identify a USB host, and UDC resets are not physical unplug.
// Never infer an unplug just from battery current or USB "online" (PD changes).
func readUSBCable(sys string) usbCable {
	cls := filepath.Join(sys, "class")
	power := usbNode(filepath.Join(cls, "power_supply/usb/present"))
	if power == "" {
		// A single Type-C port with a partner can supply physical presence on
		// devices without power_supply/usb/present. Refuse ambiguous multi-port data.
		ports, err := os.ReadDir(filepath.Join(cls, "typec"))
		if err != nil {
			return usbUnknown
		}
		single, partner := false, false
		for _, p := range ports {
			name := p.Name()
			switch {
			case name == "port0":
				single = true
			case name == "port0-partner":
				partner = true
			case strings.HasPrefix(name, "port") && !strings.HasPrefix(name, "port0-") && !strings.HasPrefix(name, "port0."):
				return usbUnknown
			}
		}
		if !single {
			return usbUnknown
		}
		power = "0"
		if partner {
			power = "1"
		}
	}
	state := usbNode(filepath.Join(cls, "android_usb/android0/state"))
	if state == "" {
		controllers, err := os.ReadDir(filepath.Join(cls, "udc"))
		if err != nil || len(controllers) != 1 {
			return usbUnknown
		}
		state = usbNode(filepath.Join(cls, "udc", controllers[0].Name(), "state"))
	}
	switch strings.ToLower(state) {
	case "disconnected", "not attached":
		if power == "0" {
			return usbDetached
		}
		if power == "1" {
			return usbPowerOnly
		}
	case "connected", "configured", "addressed", "suspended":
		if power == "1" {
			return usbConnected
		}
	case "attached", "powered", "default":
		if power == "1" {
			return usbPowerOnly
		}
	}
	return usbUnknown
}

// Only current per-interface rows in Tether state count. A historical log,
// LocalHotspotState, stale interface name or failed provisioning cannot prove
// a USB downstream is shared.
var usbTetherRow = regexp.MustCompile(`^(\S+)\s+-\s+(\w+State)\s+-\s+lastError\s*=\s*([0-9]+)$`)

func usbTetherState(dump string) (string, bool) {
	found := false
	depth := -1
	iface := ""
	seen := make(map[string]bool)
	for _, raw := range strings.Split(dump, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		left := len(raw) - len(strings.TrimLeft(raw, " \t"))
		if !found {
			if line == "Tether state:" {
				found = true
				depth = left
			}
			switch strings.ToLower(line) {
			case "log:", "logs:", "tethering log:", "tethering logs:":
				return "", false
			}
			continue
		}
		// AOSP prints this at row indentation. Some ROMs use the section's
		// indentation. Reject partial sections even when they look empty.
		if left >= depth && (line == "Upstream wanted: true" || line == "Upstream wanted: false") {
			if iface != "" && line == "Upstream wanted: false" {
				return "", false
			}
			return iface, true
		}
		m := usbTetherRow.FindStringSubmatch(line)
		if left <= depth || m == nil {
			return "", false
		}
		if !hncUSBTetherRE.MatchString(m[1]) {
			continue
		}
		// Some devices expose both NCM and RNDIS. Inactive interfaces
		// may occur in either order. Repeated or conflicting rows are unsafe.
		if m[3] != "0" || seen[m[1]] {
			return "", false
		}
		seen[m[1]] = true
		switch m[2] {
		case "TetheredState":
			if iface != "" {
				return "", false
			}
			iface = m[1]
		case "AvailableState", "UnavailableState":
		default:
			return "", false
		}
	}
	return "", false
}
