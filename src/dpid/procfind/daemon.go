package procfind

import "strings"

// DaemonArgs 只认常驻启动参数。args 是去掉 argv[0] 后的 NUL 分隔原文，
// 不能先按空格拼接，否则配置文件名也可能被当作一次性命令。
func DaemonArgs(name, args string) bool {
	for args != "" {
		var arg string
		arg, args, _ = strings.Cut(args, "\x00")
		if name == "hotspotd" {
			switch arg {
			case "-d", "--no-discovery":
				continue
			case "-l":
				if args == "" {
					return false
				}
				_, args, _ = strings.Cut(args, "\x00")
				continue
			default:
				return false
			}
		}
		key, _, inline := strings.Cut(arg, "=")
		if strings.HasPrefix(key, "--") {
			key = key[1:]
		}
		switch name {
		case "hnc_dpid":
			if key != "-config" {
				return false
			}
		case "hnc_httpd":
			switch key {
			case "-no-tls":
				continue
			case "-hnc-dir", "-bind", "-port", "-http-port", "-loopback-port":
			default:
				return false
			}
		case "hnc_launcher", "hnc_watchdog":
			return false
		default:
			// 自定义程序仍由调用者核对程序名。
			return true
		}
		if !inline {
			if args == "" {
				return false
			}
			_, args, _ = strings.Cut(args, "\x00")
		}
	}
	return true
}
