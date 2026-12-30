"""HNC 离线验收。所有地址只存在于本次启动的三个私有网络空间内。"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess as sp
import time
import urllib.request

OUT = Path("/out")
ROOT = Path("/data/local/hnc")
CLIENT = {4: "192.168.43.5", 6: "2001:db8:1::5"}
SERVER = {4: "198.51.100.2", 6: "2001:db8:2::2"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def write(name, data):
    temp = OUT / (name + ".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + "\n")
    temp.replace(OUT / name)


def call(*args, timeout=15):
    return sp.check_output(args, text=True, timeout=timeout).strip()


def ns(kind, pid="self"):
    return os.readlink(f"/proc/{pid}/ns/{kind}")


def guard():
    # 二次校验。即使误直接运行 Python，也不能走到任何改动网络的命令。
    require(os.getuid() == 0 and os.environ.get("HNC_DIR") == str(ROOT), "需要沙盒")
    for kind in ("pid", "net"):
        outer = os.environ.get("OUTER_" + kind.upper(), "")
        require(re.fullmatch(kind + r":\[\d+\]", outer) and
                ns(kind) == ns(kind, 1) != outer, "命名空间无效")
    mapping = Path("/proc/self/uid_map").read_text().split()
    require(len(mapping) == 3 and mapping[0] == "0" and int(mapping[1]) > 0 and
            mapping[2] == "1", "禁止在真实 root 下运行")
    require(os.statvfs("/sys").f_flag & os.ST_RDONLY and
            os.listdir("/sys/class/net") == ["lo"] and
            [e["ifname"] for e in json.loads(call("ip", "-j", "link"))] == ["lo"],
            "存在非实验网卡")
    for family in ("-4", "-6"):
        require(not call("ip", family, "route", "show", "default"), "存在默认路由")


def ip(*args):
    call("ip", *args)


def endpoint(lan, peer, local, remote):
    holder = sp.Popen(["unshare", "--net", "sleep", "infinity"])
    for _ in range(100):
        if ns("net", holder.pid) != ns("net"):
            break
        time.sleep(.01)
    else:
        raise RuntimeError("端点网络空间建立失败")
    pid = str(holder.pid)
    prefix = ["nsenter", "--net", "--target", pid]
    ip("link", "add", lan, "type", "veth", "peer", "name", peer, "netns", pid)
    ip("link", "set", lan, "up")
    for dev in ("lo", peer):
        call(*prefix, "ip", "link", "set", dev, "up")
    for family, mask, opts in ((4, "/24", []), (6, "/64", ["nodad"])):
        gateway = local[family][:-1] + "1"
        dest = remote[family][:-1] + "0" + mask
        ip("addr", "add", gateway + mask, "dev", lan, *opts)
        call(*prefix, "ip", "addr", "add", local[family] + mask, "dev", peer, *opts)
        call(*prefix, "ip", "route", "add", dest, "via", gateway)
    for space, dev in (([], lan), (prefix, peer)):
        call(*space, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
    return holder, prefix


def script(name, *args):
    with (OUT / "control.log").open("a") as log:
        sp.run(["sh", "bin/" + name + ".sh", *args], check=True, timeout=40,
               stdout=log, stderr=sp.STDOUT)


def fingerprint(directory):
    digest = hashlib.sha256()
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            digest.update(str(path.relative_to(directory)).encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def install():
    ROOT.mkdir(parents=True)
    os.chdir(ROOT)
    for dirname in ("run", "etc", "bin", "logs", "data"):
        Path(dirname).mkdir(mode=0o700)
    for src in (*Path("/src/bin").glob("*.sh"), Path("/src/bin/hnc_json"),
                *Path("/native").iterdir()):
        shutil.copy(src, "bin")
    shutil.copy("/src/module.prop", ".")
    shutil.copytree("/src/webroot", "webroot")
    shutil.copytree("/src/data/dpi_rules.d", "etc/dpi_rules.d")
    for src in Path("/src/data").glob("*.json"):
        shutil.copy(src, "data" if src.name == "rules.json" else "etc")
    # 代替 Android 开热点的准备步骤。设备、规则、探测和统计全部交给原进程。
    Path("run/hnc_state").write_text("ACTIVE:wlan2\n")
    for name in ("active_iface", "iface.cache"):
        Path("run", name).write_text("wlan2\n")
    Path("etc/dpi_config.json").write_text(json.dumps({"iface": "wlan2",
                                                       "run_dir": str(ROOT / "run")}))
    secret = secrets.token_hex(32)
    Path("run/local_admin.secret").write_text(secret + "\n")
    Path("run/local_admin.secret").chmod(0o600)
    return secret


class Sandbox:
    def __init__(self):
        guard()
        self.services = {}
        self.secret = install()
        ip("link", "set", "lo", "up")
        self.left, self.client = endpoint("wlan2", "client", CLIENT, SERVER)
        self.right, self.server = endpoint("cell0", "server", SERVER, CLIENT)
        require(len({ns("net"), ns("net", self.left.pid), ns("net", self.right.pid)}) == 3,
                "三个网络空间必须相互隔离")
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
        Path("/proc/sys/net/ipv6/conf/all/forwarding").write_text("1")
        time.sleep(1.3)  # 等内核完成 IPv6 链路本地地址配置
        self.reachable()
        devices = json.loads(call("ip", "-j", "neigh", "show", "dev", "wlan2"))
        self.mac = next(d["lladdr"] for d in devices if d["dst"] == CLIENT[4])
        require(any(d.get("lladdr") == self.mac and d["dst"] == CLIENT[6] for d in devices),
                "双栈邻居不匹配")
        self.info = {
            "module": dict(line.split("=", 1) for line in Path("module.prop").read_text().splitlines()
                           if line.startswith(("version=", "versionCode="))),
            "linux": os.uname().release, "arch": os.uname().machine,
            "iperf3": call("iperf3", "-v").splitlines()[0].split(" (")[0],
            "webroot_sha256": fingerprint("webroot"), "native_sha256": fingerprint("/native"),
            "private_netns": 3, "offload": "adapter_null", "veth": ["wlan2", "cell0"],
        }

    def reachable(self):
        for family in (4, 6):
            call(*self.client, "ping", "-n", "-c", "2", "-i", "0.1", "-W", "2", SERVER[family])

    def start(self, name, *args):
        with (OUT / (name + ".log")).open("a") as log:
            self.services[name] = sp.Popen(["bin/" + name, *args], stdout=log, stderr=sp.STDOUT)

    def check(self):
        for name, process in self.services.items():
            require(process.poll() is None, name + " 意外退出")

    def boot(self):
        call("bin/fork_probe", "/system/bin/true", timeout=5)
        require(call("bin/hnc_launcher", "--version").startswith("hnc_launcher "), "启动器未通过")
        Path("run/dpid_launcher.choice").write_text("launcher\n")
        script("capability_probe")
        caps = json.loads(Path("run/capabilities.json").read_text())
        for key in ("probe_complete", "tc_htb", "tc_mirred", "tc_ifb", "uplink_supported"):
            require(caps.get(key) is True, "内核缺少 " + key)
        require(caps["probe_iface"] == "wlan2", "内核探测接口错误")
        self.info["capabilities"] = {k: caps[k] for k in (
            "probe_iface", "tc_qos_mode", "uplink_mode", "tc_cake", "tc_fq_codel", "tc_htb")}
        script("tc_manager", "init", "wlan2")
        script("iptables_manager", "init", "wlan2")
        self.start("hotspotd", "-l", "logs/hotspotd.log")
        self.start("hnc_httpd", "-bind", "none", "-http-port", "0")
        self.start("hnc_launcher")
        self.start("hnc_watchdog")
        end = time.monotonic() + 25
        # 无历史策略时看门狗不必重放，显式执行一次完整恢复并核对其回执。
        script("tc_manager", "restore", "wlan2")
        verified = OUT / "control.log"
        roster = Path("data/devices.json")
        while time.monotonic() < end:
            self.check()
            if (verified.exists() and "RESTORE_VERIFY=verified iface=wlan2" in verified.read_text()
                    and roster.exists() and self.mac in roster.read_text()):
                break
            self.reachable()
            time.sleep(.25)
        else:
            raise RuntimeError("看门狗未能确认设备与队列")
        require(self.mac in json.dumps(self.api("devices")), "设备 API 未发现当前客户端")
        self.info["discovery"] = "watchdog"
        self.info["programs"] = sorted([*self.services, "hnc_dpid"])
        self.worker_pid()
        health = self.api("health")
        require(health["status"] == "ok" and str(health["version_code"]) ==
                self.info["module"]["versionCode"], "服务版本不匹配")

    def worker_pid(self):
        pid = int(Path("run/dpid.pid").read_text().strip())
        process = Path("/proc", str(pid))
        owner = self.services["hnc_launcher"].pid
        require(pid > 1 and ns("net", pid) == ns("net") and
                (process / "exe").readlink() == ROOT / "bin/hnc_dpid" and
                re.search(rf"^PPid:\s+{owner}$", (process / "status").read_text(), re.M),
                "无法确认 DPI 子进程归属")
        return pid

    def api(self, path, action=None):
        return self.api_response(path, action)[1]

    def api_response(self, path, action=None):
        request = urllib.request.Request("http://127.0.0.1:8444/api/" + path,
            data=json.dumps(action).encode() if action else None,
            headers={"X-HNC-Local-Admin": self.secret, "X-HNC-CSRF": "1",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=40 if action else 4) as response:
            return response.status, json.load(response)

    def action(self, name, **params):
        result = self.api("action", {"action": name, "params": params})
        with (OUT / "actions.jsonl").open("a") as log:
            log.write(json.dumps({"action": name, "params": params,
                                  "result": result}, ensure_ascii=False) + "\n")
        require(result.get("ok") is True, f"{name} 失败 {result}")
        return result

    def limit(self, rate, *, shared=False):
        value = f"{rate}mbit"
        result = self.action("rule_set", mac=self.mac, rate_down=value, rate_up=value)
        require(result.get("status") == "applied" and
                result.get("steps", {}).get("readback") == "verified", f"读回失败 {result}")
        for iface in ("wlan2", "ifb0"):
            classes = call("tc", "-s", "class", "show", "dev", iface)
            (OUT / f"{rate}-{iface}.txt").write_text(classes + "\n")
            floor = "512bit" if shared else f"{rate}Mbit"
            require(re.search(rf"^class htb 1:(?!9999\b)[0-9a-f]+ parent 1:1 .*"
                              rf"rate {floor} ceil {rate}Mbit\b", classes, re.M),
                    f"{iface} 设备保底或上限与目标不符 {classes}")

    def start_tls(self):
        call("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-x509", "-noenc", "-days", "1", "-keyout", "/tmp/lab.key", "-out", "/tmp/lab.crt",
             "-subj", "/CN=files.hnc.test", "-addext", "subjectAltName=DNS:files.hnc.test")
        self.tls = sp.Popen([*self.server, "openssl", "s_server", "-accept", "443", "-www",
                            "-cert", "/tmp/lab.crt", "-key", "/tmp/lab.key"], stdout=sp.DEVNULL)
        time.sleep(.25)
        for _ in range(3):
            self.get_tls()
        for _ in range(26):
            state = self.api("dpi_state").get("state") or {}
            if state.get("capture_available") and state.get("stats", {}).get("tls_events", 0) > 0:
                self.info["dpi"] = {k: state.get(k) for k in
                    ("capture_status", "interface", "mode", "module_version", "ipv6_capture")}
                self.info["dpi"]["tls_events_at_start"] = state["stats"]["tls_events"]
                require(state["interface"] == "wlan2" and state["mode"] == "ok" and
                        state["module_version"] == self.info["module"]["version"], "DPI 不可用")
                return
            time.sleep(.4)
        raise RuntimeError("真实 HTTPS 未产生可读取的 DPI 事件")

    def get_tls(self):
        code = call(*self.client, "curl", "-fsS", "--max-time", "4", "--cacert", "/tmp/lab.crt",
                    "--resolve", "files.hnc.test:443:" + SERVER[4], "-o", "/dev/null",
                    "-w", "%{http_code}", "https://files.hnc.test/")
        require(code == "200", "HTTPS 响应异常")

    def stop(self, observe=None):
        # 按正式关闭顺序先停看门狗，再停启动器和写者，最后才停热点进程。
        for name, p in reversed(self.services.items()):
            if p.poll() is None:
                if observe:
                    observe("before_" + name)
                p.terminate()
                p.wait(timeout=10)
                if observe:
                    observe("after_" + name)
