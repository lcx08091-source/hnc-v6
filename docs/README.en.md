# HNC · Android hotspot management

[中文](../README.md) · [Stable release](https://github.com/lcx08091-source/hnc-v6/releases/latest) · [Changelog](../CHANGELOG.md) · [Report a bug](https://github.com/lcx08091-source/hnc-v6/issues)

On a rooted Android phone, see connected hotspot devices, track data use and set bandwidth limits by device or app. You can also manage access rules, simulate delay and packet loss, and control network access for apps on the phone.

**Dev v6.5.0-rc.2** is a prerelease for device testing. Check the active Wi-Fi hotspot in Settings under Device capabilities. A successful probe shows kernel support. Check queue counters during a transfer and compare the total speed received by all clients. Before upgrading, stop temporary radio trials, verify that the previous settings are restored, back up your configuration and keep the original package for your CPU architecture. See the [device checklist and rollback guide in Chinese](v6.5/06-rc2-phone.md).

## Install

1. Download a module ZIP from [Releases](https://github.com/lcx08091-source/hnc-v6/releases). Most devices use `arm64`. For 32-bit ARM Android, use `armv7` with Magisk.
2. Install with KernelSU, SukiSU, APatch or Magisk and reboot.
3. Open the module WebUI or visit [127.0.0.1:8444](http://127.0.0.1:8444/) on the phone and follow the pairing prompts.

## Updates and pause

- **Settings → About → Module updates** checks stable releases by default. Dev includes prereleases and may be unstable. On ARM64, compatible local managers can subscribe separately.
- **Settings → Maintenance → Pause HNC** removes network controls and keeps your configuration. Turn off the hotspot first. Reopen the module WebUI to resume without rebooting.

Support varies by ROM and kernel. App identification uses traffic patterns and cannot recover encrypted page contents. Only manage networks you are authorized to administer.

[Compatibility](../COMPATIBILITY.md) · [Architecture](../ARCHITECTURE.md) · [License](../LICENSE)
