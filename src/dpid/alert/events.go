package alert

import (
	"fmt"

	"hnc.io/dpid/notify"
)

var emitNotification = notify.Emit

func (cfg Config) emit(category string) {
	if cfg.DisableNotify {
		return
	}
	select {
	case <-cfg.Done:
		return
	default:
		emitNotification(cfg.HNCDir, category)
	}
}

// DeviceEvent is a single, already verified view. Joined is a subset of Devices.
// A baseline may produce in-app records, but never sends a startup notification.
type DeviceEvent struct {
	Devices  map[string]Device
	Joined   map[string]bool
	Left     bool
	Baseline bool
	// 启动快照中尚未完成登记的设备。由看门狗维护，扫描成功后移除。
	Startup map[string]bool
}

// ScanDevices records unknown clients and emits at most once per category.
func ScanDevices(cfg Config, change DeviceEvent) (int, error) {
	uc, _, err := ReadConfig(cfg.AlertsConfigPath)
	if err != nil {
		// Presence is controlled solely by the system notification preferences.
		change.scan(cfg, AlertConfig{})
		return 0, fmt.Errorf("alerts settings: %w", err)
	}
	return change.scan(cfg, uc)
}

func (event DeviceEvent) scan(cfg Config, uc AlertConfig) (int, error) {
	recorded, err := recordUnknown(cfg, uc, event.Devices)
	count := len(recorded)
	for mac := range event.Startup {
		delete(recorded, mac)
		if d, ok := event.Devices[mac]; ok && err == nil && uc.Enabled && uc.UnknownDevice.Enabled && d.Status != "blocked" {
			delete(event.Startup, mac)
		}
	}
	if event.Baseline {
		return count, err
	}

	// Preserve the existing quiet hours for unknown-device alerts. If every
	// arrival already has its own alert, let the dispatcher select one of
	// unknown or online according to the user's system notification settings.
	unknown := len(recorded) > 0 && !inQuietHours(nowLocal(), uc.UnknownDevice)
	if unknown && event.onlyUnknown(recorded) {
		cfg.emit("unknown_online")
	} else {
		if unknown {
			cfg.emit("unknown")
		}
		if len(event.Joined) > 0 {
			cfg.emit("online")
		}
	}
	if event.Left {
		cfg.emit("offline")
	}
	return count, err
}

func (event DeviceEvent) onlyUnknown(recorded map[string]bool) bool {
	for mac := range event.Joined {
		if !recorded[mac] {
			return false
		}
	}
	return len(event.Joined) > 0
}

// RunTraffic checks history independently of the device writer and its health.
func RunTraffic(cfg Config) (int, error) {
	uc, _, err := ReadConfig(cfg.AlertsConfigPath)
	if err != nil {
		return 0, fmt.Errorf("alerts settings: %w", err)
	}
	if !uc.Enabled {
		return 0, nil
	}
	return detectAnomalyTraffic(cfg, uc)
}
