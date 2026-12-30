"""额外客户端在独立 netns 内，通过第一台客户端空间内的透明网桥共享热点。"""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time
from datetime import datetime, timezone
from contextlib import ExitStack

from sandbox import CLIENT, SERVER, OUT, Sandbox, call, ns, require, write
from aggregate_check import assess

SECOND = {4: "192.168.43.6", 6: "2001:db8:1::6"}


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def add_peer(lab):
    # Sandbox 已校验私有 user、PID、mount、netns、无默认路由和初始 lo。
    extra = sp.Popen(["unshare", "--net", "sleep", "infinity"])
    for _ in range(100):
        private = {ns("net"), *(ns("net", p.pid) for p in (lab.left, lab.right, extra))}
        if len(private) == 4 and os.environ["OUTER_NET"] not in private:
            break
        time.sleep(.01)
    else:
        raise RuntimeError("需要四个不同的私有网络空间")
    lab.extra = extra
    peer = ["nsenter", "--net", "--target", str(extra.pid)]
    first = lab.client
    require([e["ifname"] for e in json.loads(call(*peer, "ip", "-j", "link"))] == ["lo"],
            "额外客户端空间必须为空")
    for prefix in [peer, first]:
        for family in ("-4", "-6"):
            require(not call(*prefix, "ip", family, "route", "show", "default"), "客户端存在默认路由")
    call(*first, "ip", "link", "add", "br0", "address", lab.mac, "type", "bridge")
    call(*first, "ip", "link", "add", "port2", "type", "veth", "peer", "name", "client2",
         "netns", str(extra.pid))
    for dev in ["client", "port2"]:
        call(*first, "ip", "link", "set", dev, "master", "br0")
        call(*first, "ip", "link", "set", dev, "up")
    call(*first, "ip", "link", "set", "br0", "up")
    for dev in ["lo", "client2"]:
        call(*peer, "ip", "link", "set", dev, "up")
    for prefix, dev in [(first, "port2"), (peer, "client2")]:
        call(*prefix, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
    for ip, suffix, gateway, dest in [(4, "/24", "192.168.43.1", "198.51.100.0/24"),
                                      (6, "/64", "2001:db8:1::1", "2001:db8:2::/64")]:
        call(*first, "ip", "addr", "del", CLIENT[ip] + suffix, "dev", "client")
        flags = ["nodad"] if ip == 6 else []
        for prefix, dev, address in [(first, "br0", CLIENT), (peer, "client2", SECOND)]:
            call(*prefix, "ip", "addr", "add", address[ip] + suffix, "dev", dev, *flags)
            call(*prefix, "ip", "route", "replace", dest, "via", gateway, "dev", dev)
    time.sleep(1.4)
    lab.clients = [(first, CLIENT), (peer, SECOND)]
    reach(lab)
    neighbors = json.loads(call("ip", "-j", "neigh", "show", "dev", "wlan2"))
    macs = {d["dst"]: d.get("lladdr") for d in neighbors}
    require(macs.get(CLIENT[4]) == macs.get(CLIENT[6]) == lab.mac and
            macs.get(SECOND[4]) == macs.get(SECOND[6]) and macs.get(SECOND[4]) and
            macs[SECOND[4]] != lab.mac, "双栈邻居或 MAC 不符")
    lab.macs = [lab.mac, macs[SECOND[4]]]
    lab.info.update(private_netns=4, clients=[CLIENT, SECOND], client_macs=lab.macs)
    write("neighbors.json", neighbors)


def reach(lab):
    for prefix, _ in lab.clients:
        for ip in [4, 6]:
            call(*prefix, "ping", "-n", "-c", "2", "-i", ".1", "-W", "2", SERVER[ip])


def discover(lab):
    end = time.monotonic() + 20
    while time.monotonic() < end:
        devices = json.dumps(lab.api("devices"))
        roster = Path("data/devices.json").read_text()
        if all(mac in devices and mac in roster for mac in lab.macs):
            return
        reach(lab)
        time.sleep(.2)
    raise RuntimeError("看门狗和 API 未同时发现两台设备")


def cap(lab, mac):
    res = lab.action("rule_set", mac=mac, rate_down="20mbit", rate_up="20mbit")
    require(res.get("status") == "applied" and res.get("steps", {}).get("readback") == "verified",
            "设备 20 Mbps 读回未确认")


def read_shaper(lab, active):
    # 聚合快照由后台刷新，active_tier 只表示探测结果。
    expected = 10000 if active else 0
    deadline = time.monotonic() + 10
    sample = {}
    while time.monotonic() < deadline:
        view = lab.api("vector_sync")
        layer = view.get("extensions", {}).get("dataplane_tier", {})
        sample = {k: layer.get(k) for k in ("shaper_backend", "shaper_status",
                                            "global_down_kbps", "global_up_kbps")}
        if (sample["global_down_kbps"] == sample["global_up_kbps"] == expected and
                sample["shaper_status"] == "applied" and
                sample["shaper_backend"] in {"netlink_htb", "tc_batch", "tc_shell"}):
            require(not lab.info["native_dp_disabled"] or sample["shaper_backend"] == "tc_shell",
                    "指定兼容路径后未走 Shell")
            print("实际整形路径", sample, flush=True)
            return sample
        time.sleep(.3)
    raise RuntimeError(f"整形执行路径或目标未确认 {sample}")


def global_cap(lab, active):
    opts = (dict(enabled="true", autorate_enabled="false", rate_down="10mbit", rate_up="10mbit")
            if active else dict(enabled="false"))
    res = lab.action("global_shaper_set", **opts)
    require(res.get("status") == "verified", "全局读回未确认")
    phase = "enable" if active else "disable"
    write("shaper-" + phase + ".json", read_shaper(lab, active))


def counters(name):
    data = {}
    for dev in ("wlan2", "ifb0"):
        report = call("tc", "-s", "class", "show", "dev", dev)
        (OUT / (name + "-" + dev + ".txt")).write_text(report + "\n")
        data[dev] = {k: dict(class_info=details, bytes=int(b)) for k, details, b in
                     re.findall(r"^class htb (1:[0-9a-f]+) (.*)\n\s*Sent (\d+) bytes", report, re.M)}
        require("1:1" in data[dev] and "1:9999" in data[dev], "缺少 HTB 根或默认类")
    return data


def traffic(lab, phase, family, direction):
    name = f"{phase}-v{family}-{direction}"
    print(now(), name, flush=True)
    lab.check()
    reach(lab)
    start_classes = counters(name + "-start")
    processes = []
    with ExitStack() as stack:
        def spawn(prefix, args, filename):
            log = stack.enter_context((OUT / filename).open("wb"))
            process = sp.Popen([*prefix, "iperf3", "-J", *args], stdout=log)
            processes.append(process)
            return process

        try:
            txs = []
            for i, (prefix, client) in enumerate(lab.clients):
                tx, rx, source, dest = ((prefix, lab.server, client[family], SERVER[family])
                                        if direction == "up" else
                                        (lab.server, prefix, SERVER[family], client[family]))
                port = str(5201+i)
                spawn(rx, ["-s", "-1", "-p", port, "-B", dest], f"{name}-{i}-rx.json")
                # 每个端点传输上限 30 Mbps。无单机策略也不会跑到 veth 的物理极限。
                txs.append((tx, ["-c", dest, "-B", source, "-p", port, "-P", "2", "-t", "12",
                                 "-l", "4K", "-b", "15M"], f"{name}-{i}-tx.json"))
            time.sleep(.25)
            require(all(p.poll() is None for p in processes), "无法启动两个接收端")
            started = time.monotonic()
            for args in txs:
                spawn(*args)
            launch_ms = round((time.monotonic()-started)*1000, 3)
            require(launch_ms <= 250, "两台发送端启动未同步")
            for p in processes:
                require(p.wait(timeout=max(1, started+20-time.monotonic())) == 0, "iperf3 未正常退出")
            elapsed = round(time.monotonic()-started, 3)
        finally:
            for p in processes:
                if p.poll() is None:
                    p.kill()
                    p.wait()
    lab.check()
    end_classes = counters(name + "-end")
    timing = dict(launch_ms=launch_ms, wall_s=elapsed)
    write(name + "-timing.json", timing)
    row = assess(OUT, phase, family, direction, timing, start_classes, end_classes)
    print(name, [c["mbps"] for c in row["receivers"]], row["total_mbps"], row["errors"], flush=True)
    return row


def run(mode):
    families = {"aggregate621-4":[4], "aggregate621-6":[6], "aggregate621-dual":[4,6]}[mode]
    lab = Sandbox()
    report = dict(suite=mode, started_utc=now(), environment=lab.info, completed=False, measurements=[])
    try:
        add_peer(lab)
        route = Path("/lab/aggregate-mode").read_text().strip()
        require(route in ("auto", "shell"), "未知执行选择")
        flag = Path("run/native_dp.disabled")
        if route == "shell":
            flag.touch(exist_ok=False)
        lab.info.update(requested_path=route, native_dp_disabled=flag.exists())
        require(flag.exists() == (route == "shell"), "执行模式切换未完成")
        lab.boot()
        discover(lab)
        lab.start_tls()
        write("info.json", lab.info)
        cap(lab, lab.macs[0])
        global_cap(lab, True)
        for phase in ("default", "both", "reset"):
            if phase == "both":
                cap(lab, lab.macs[1])
            if phase == "reset":
                global_cap(lab, False)
            for family in families:
                for direction in ("down", "up"):
                    row = traffic(lab, phase, family, direction)
                    report["measurements"].append(row)
                    write("sla_result.json", report)
        lab.check()
        reach(lab)
        discover(lab)
        lab.stop()
        errors = [row["name"] for row in report["measurements"] if row["errors"]]
        require(not errors, "未达到聚合或恢复目标 " + ", ".join(errors))
        report["completed"] = True
    finally:
        report["finished_utc"] = now()
        write("sla_result.json", report)
        for log in ("tc", "watchdog", "dpid", "dpid_launcher"):
            path = Path("logs", log + ".log")
            if path.is_file():
                (OUT / (log+".log")).write_bytes(path.read_bytes())
