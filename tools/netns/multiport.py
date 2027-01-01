"""第二个受管 Wi-Fi 口在启动后才接入。只从 run.sh 创建的私有空间进入。"""
from ipaddress import ip_address
import json
from pathlib import Path
import time

from measure import transfer
from sandbox import SERVER, call, endpoint, ns, require, write

PEER = {4: "192.168.44.6", 6: "2001:db8:3::6"}


def wait_for(lab, check, timeout, message):
    start = time.monotonic()
    while True:
        lab.check()
        if check():
            return round(time.monotonic() - start, 3)
        require(time.monotonic() - start < timeout, message)
        time.sleep(.5)


def multiport(lab, result):
    holder, prefix = endpoint("wlan3", "other", PEER, SERVER)
    sample = result["multiport"] = {"rates": []}
    try:
        spaces = {ns("net"), *(ns("net", p.pid) for p in (lab.left, lab.right, holder))}
        require(len(spaces) == 4, "两个客户端、上游和热点必须各在独立网络空间")
        sample["private_netns"] = len(spaces)
        call(*lab.server, "ip", "route", "add", "192.168.44.0/24", "via", "198.51.100.1")
        call(*lab.server, "ip", "-6", "route", "add", "2001:db8:3::/64", "via", "2001:db8:2::1")
        time.sleep(1.5)

        def touch():
            lab.reachable()
            for address in SERVER.values():
                call(*prefix, "ping", "-n", "-c", "2", "-i", "0.1", "-W", "2", address)

        touch()
        neighbors = json.loads(call("ip", "-j", "neigh", "show", "dev", "wlan3"))
        mac = next(row["lladdr"] for row in neighbors if row["dst"] == PEER[4])
        require(mac != lab.mac and any(row.get("lladdr") == mac and row["dst"] == PEER[6]
                                       for row in neighbors), "次口双栈归属无法确认")
        lab.action("global_shaper_set", enabled="true", autorate_enabled="false",
                   rate_down="40mbit", rate_up="40mbit")

        def discovered():
            touch()
            api = {d["mac"]: d for d in lab.api("devices")["devices"] if d.get("online")}
            flat = Path("run/devices.flat").read_text().splitlines()
            return (api.get(lab.mac, {}).get("iface") == "wlan2" and
                    api.get(mac, {}).get("iface") == "wlan3" and api[mac].get("ip") == PEER[4] and
                    f"{mac}\t{PEER[4]}\twlan3" in flat)

        sample["discovery_s"] = wait_for(lab, discovered, 35, "双口在线设备或清单不完整")

        # 禁止手工触发采样、写设备清单或用 rule_set 顺带补装 IPv4 计数规则。
        def ready():
            v4 = call("iptables", "-w", "2", "-t", "mangle", "-S", "HNC_STATS")
            v6 = call("ip6tables", "-w", "2", "-t", "mangle", "-S", "HNC_STATS").lower()
            dests = [s.split()[0].split("/")[0] for s in v6.split(" -d ")[1:]]
            path = Path("run/stats_v6_map")
            rows = path.read_text().splitlines() if path.is_file() else []
            sample.update(v4=v4, v6=v6, owners=rows)
            return (all(f" -{key} {PEER[4]}/32 " in v4 for key in ("s", "d")) and
                    f"--mac-source {mac} " in v6 and ip_address(PEER[6]) in map(ip_address, dests) and
                    any(ip_address(addr) == ip_address(PEER[6]) and owner == mac
                        for addr, owner in (line.split() for line in rows if line)))

        sample["accounting_s"] = wait_for(lab, ready, 15, "新设备尚未建立双栈统计规则")
        reply = lab.action("rule_set", mac=mac, rate_down="4mbit", rate_up="4mbit")
        require(reply.get("status") == "applied" and reply.get("steps", {}).get("readback") == "verified",
                "次口设备限速未读回")
        rule = json.loads(Path("data/rules.json").read_text())["devices"][mac]
        require(rule["limit_enabled"] and rule["down_mbps"] == rule["up_mbps"] == 4, "限速未保存")
        for version in (4, 6):
            for direction in ("down", "up"):
                key = f"secondary-{version}-{direction}"
                reading, _ = transfer(lab, version, direction, "TCP", 4, 1, key, peer=(prefix, PEER))
                sample["rates"].append(reading)
                require(reading["passed"], f"{key} 实收偏离目标 {reading}")

        def kernel_bytes(program, rx, tx):
            text = call(program, "-w", "2", "-t", "mangle", "-L", "HNC_STATS", "-nvx")
            # 使用本次内核实际输出，忽略 legacy 与 nft 间的可选列。
            rows = [line.lower().split() for line in text.splitlines() if " RETURN " in line]
            down = [int(r[1]) for r in rows if r[-1] == rx]
            up = [int(r[1]) for r in rows if r[-2:] == tx]
            require(len(down) == len(up) == 1, f"次口统计规则缺失或重复 {text}")
            return down + up

        def counted():
            api = lab.api("live?devices=1")
            shown = next((d for d in api["devices"] if d["mac"] == mac), {})
            record = json.loads(Path("data/devices.json").read_text()).get(mac, {})
            parts = record.get("stats_families") or []
            kernel = kernel_bytes("iptables", PEER[4], [PEER[4], "0.0.0.0/0"])
            kernel += kernel_bytes("ip6tables", PEER[6], ["mac", mac])
            totals = [shown.get("rx_bytes"), shown.get("tx_bytes")]
            sample.update(stats_families=parts, kernel=kernel, live=totals)
            # 四次传输结束后等待同一份采样。接收净荷只作下界，协议开销仅与内核计数比较。
            return (parts == kernel and totals == [parts[0] + parts[2], parts[1] + parts[3]] and
                    all(n >= rate["bytes"] for n, rate in zip(parts, sample["rates"])))

        wait_for(lab, counted, 16, "计费记录未覆盖次口四个方向实收净荷")
        require(lab.action("rule_clear", mac=mac).get("status") == "applied", "次口设备限速未撤销")
        lab.action("global_shaper_set", enabled="false")
    finally:
        write("multiport.json", sample)
        holder.terminate()
        holder.wait(timeout=5)
