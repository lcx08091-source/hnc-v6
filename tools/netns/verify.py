"""离线复算 full、stacked 或 steady。读取归档的 iperf3 接收端、ping 和稳态记录。"""
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import sys


def check(ok, name):
    if not ok:
        raise ValueError(f"证据不一致或超出门槛 {name}")


def p95(values):
    return sorted(values)[math.ceil(len(values) * .95) - 1]


LAN = {4: "192.168.43.5", 6: "2001:db8:1::5"}
WAN = {4: "198.51.100.2", 6: "2001:db8:2::2"}


def check_peers(raw, measurement, name):
    ip = measurement["ip"]
    check(ip in LAN and measurement["direction"] in ("up", "down"), name)
    dst, src = (WAN[ip], LAN[ip]) if measurement["direction"] == "up" else (LAN[ip], WAN[ip])
    peers = raw["start"]["connected"]
    check(len(peers) == measurement["streams"] > 0 and
          all(p["local_host"] == dst and p["remote_host"] == src for p in peers), name)


def verify_steady(doc, read, rate):
    env = doc["environment"]
    samples = read("steady-samples")
    steady = doc["steady"]
    check(180 <= steady["seconds"] < 195 and len(samples) == 180 and
          steady["browser"] == read("live") and not steady["browser"]["errors"], "稳态")
    check(steady == read("steady-result") and set(steady["poll"]) == {"devices", "health", "dpi_state"}
          and set(steady["memory"]) == set(env["programs"]) and
          samples[-1]["tls_events"] - samples[0]["tls_events"] == steady["tls_events_delta"] > 0,
          "稳态采样范围")
    timer = steady["browser"]["timer"]
    check(timer["samples"] >= 1500 and timer["p95_delay_ms"] <= 50 and timer["max_delay_ms"] <= 1000
          and steady["browser"]["apiResponses"] > 0 and len(steady["browser"]["pages"]) == 15,
          "浏览器响应")
    for key, stats in steady["poll"].items():
        times = [s["api_ms"][key] for s in samples]
        check(len(times) == stats["count"] and p95(times) == stats["p95_ms"] <= 250
              and sorted(times)[89] == stats["p50_ms"] and max(times) == stats["max_ms"] < 2000, key)
    for name, memory in steady["memory"].items():
        for field in ("rss_kib", "fds"):
            windows = [statistics.median(s["processes"][name][field] for s in samples
                       if "processes" in s and s["time_s"] // 60 == minute) for minute in range(3)]
            peak = max(s["processes"][name][field] for s in samples if "processes" in s)
            bound = 8192 if field == "rss_kib" else 4
            check(memory[field + "_median"] == windows and memory[field + "_peak"] == peak
                  and windows[2] - windows[1] == memory[field + "_delta_last"] <= bound, name)
    mixed = read("steady-load")
    check(len(mixed) == steady["transfers"] == 12, "混合流量")
    for index, transfer in enumerate(mixed):
        expected = (4 if index % 4 < 2 else 6, "up" if index % 3 == 1 else "down",
                    "TCP" if index % 2 == 0 else "UDP", 4 if index % 2 == 0 else 1, 20)
        fields = ("ip", "direction", "protocol", "streams", "target_mbps")
        check(tuple(transfer[key] for key in fields) == expected and transfer["passed"] is True,
              f"混合传输 {index} 的协议、方向或目标")
        check(rate(f"mix-{index:02}", transfer), index)
    speeds = [transfer["mbps"] for transfer in mixed]
    check(steady["mbps_range"] == [min(speeds), max(speeds)], "混合传输速率范围")


def verify(directory, suite="full"):
    def read(name):
        return json.loads((directory / (name + ".json")).read_text())

    def ping(name, record, ip):
        text = (directory / (name + ".ping")).read_text()
        check(text.startswith(f"PING {WAN[ip]} "), name)
        values = [float(s) for s in re.findall(r"time=([\d.]+) ms", text)]
        check(values and record["received"] == len(values) and record["p95_ms"] == p95(values)
              and record["p50_ms"] == sorted(values)[(len(values) - 1) // 2]
              and record["max_ms"] == max(values) and record["lost"] == record["sent"] - len(values)
              and f'{record["sent"]} packets transmitted, {len(values)} received' in text, name)

    def rate(name, measurement):
        raw = read(name)
        check_peers(raw, measurement, name)
        test = raw["start"]["test_start"]
        sums = [i["sum"] for i in raw["intervals"][2:12]]
        check(test["duration"] == 12 and test["num_streams"] == measurement["streams"]
              and test["protocol"] == measurement["protocol"] and len(sums) == 10
              and abs(sums[0]["start"] - 2) <= .25 and abs(sums[-1]["end"] - 12) <= .5
              and all(s["sender"] is False and not s["omitted"] and .5 < s["seconds"] < 1.5
                      for s in sums), name)
        if test["protocol"] == "UDP":
            check(test["target_bitrate"] == measurement["target_mbps"] * 1050000, name)
            check(round(raw["end"]["sum_received"]["lost_percent"], 3)
                  == measurement["udp_lost_percent_total"] and test["blksize"] == 1200, name)
        size = sum(s["bytes"] for s in sums)
        seconds = sum(s["seconds"] for s in sums)
        mbps = round(8 * size / seconds / 1e6, 4)
        delta = round((mbps / measurement["target_mbps"] - 1) * 100, 3)
        check(measurement["bytes"] == size and measurement["seconds"] == round(seconds, 6)
              and measurement["mbps"] == mbps and measurement["error_pct"] == delta, name)
        return abs(delta) <= 15

    doc = read("sla_result")
    check(suite in ("full", "stacked", "steady") and doc.get("completed") and doc["suite"] == suite,
          "未完成指定验收")
    env = doc["environment"]
    check(env["module"]["version"] == env["dpi"]["module_version"] and
          env["private_netns"] == 3 and set(env["programs"]) ==
          {"hnc_httpd", "hnc_watchdog", "hnc_dpid", "hnc_launcher", "hotspotd"}, "运行环境")
    native = hashlib.sha256()
    rows = [line.split("  ") for line in (directory / "native.sha256").read_text().splitlines()]
    for digest, name in sorted(rows, key=lambda pair: pair[1]):
        native.update(name.encode() + b"\x00" + bytes.fromhex(digest))
    check(env == read("info") and env["native_sha256"] == native.hexdigest(), "原生程序摘要")
    if suite == "steady":
        verify_steady(doc, read, rate)
        print(env["module"]["version"], "三分钟混合传输、轮询、进程及浏览器记录复算通过")
        return
    if suite == "stacked":
        expected = [("global", 4, 10, 10), ("added", 6, 10, 10), ("down", 4, 10, 20),
                    ("up", 6, 20, 10), ("removed", 4, 20, 20), ("reapplied", 4, 10, 10)]
        check(len(doc["measurements"]) == 12, "单设备叠加样本数")
        for index, entry in enumerate(doc["measurements"]):
            phase, family, down, up = expected[index // 2]
            direction, target = ("up", up) if index % 2 else ("down", down)
            label = phase + "-" + direction
            check(entry["phase"] == phase and 1 <= len(entry["attempts"]) <= 2, label)
            kernel = (directory / (label + ".classes")).read_text()
            cap = "10Mbit" if target == 10 else "1Gbit"
            check(re.search(rf"^class htb 1:1 root .*rate {cap} ceil {cap}\b", kernel, re.M), label)
            device_rows = re.findall(r"^class htb 1:(?!9999\b)[0-9a-f]+ parent 1:1 .*"
                                     r"rate (\S+) ceil (\S+)", kernel, re.M)
            floor = "512bit" if target == 10 else "20Mbit"
            check(device_rows == ([] if phase == "global" else [(floor, "20Mbit")]), label)
            for number, item in enumerate(entry["attempts"], 1):
                check(item["ip"] == family and item["direction"] == direction and
                      item["target_mbps"] == target and item["protocol"] == "TCP" and
                      item["streams"] == 4, label)
                ok = rate(f"{label}-{number}", item)
                check(ok == item["passed"] == (number == len(entry["attempts"])), label)
        print(env["module"]["version"], "单设备总控、叠加、单向与恢复共 12 组实收符合目标")
        return
    required = {(ip, target, direction, protocol) for ip in (4, 6) for target in (1, 20, 100)
                for direction in ("up", "down") for protocol in ("TCP", "UDP")}
    for row in doc["throughput"]:
        attempts = row["attempts"]
        check(1 <= len(attempts) <= 2 and read(row["name"] + "-attempts") == attempts,
              row["name"])
        for seq, item in enumerate(attempts, 1):
            name = f'{row["name"]}-{seq}'
            expected = f'v{item["ip"]}-{item["target_mbps"]}-{item["direction"]}-{item["protocol"]}'
            check(row["name"] == expected, name)
            ok = rate(name, item)
            if item["target_mbps"] == 20 and item["protocol"] == "TCP":
                latency = item["latency"]
                ping(name + "-loaded", latency["saturated"], item["ip"])
                ping(name + "-recover", latency["recovery"], item["ip"])
                family = doc["latency"]["v" + str(item["ip"])]
                sat, recovered = latency["saturated"], latency["recovery"]
                check(sat["sent"] == 100 and recovered["sent"] == 40, name)
                ok = (ok and sat["p95_ms"] <= 250 and sat["lost"] <= 2 and recovered["lost"] == 0
                      and recovered["p95_ms"] <= family["direct"]["p95_ms"] + 5)
                if seq == len(attempts):
                    check(family[item["direction"]] == latency, name)
            check(item["passed"] == ok and ok == (seq == len(attempts)), name)
        check(ok and item["passed"] and (item["protocol"] == "UDP" or
              item["streams"] >= (100 if item["target_mbps"] == 100 else 4)), name)
        required.remove((item["ip"], item["target_mbps"], item["direction"], item["protocol"]))
    check(not required, required)
    for family in ("v4", "v6"):
        row = doc["latency"][family]
        for stage in ("direct", "light"):
            ping(stage + "-" + family, row[stage], int(family[1]))
        delta = round(row["light"]["p95_ms"] - row["direct"]["p95_ms"], 4)
        check(delta == row["p95_delta_ms"] and delta <= 5 and
              row["direct"]["sent"] == row["light"]["sent"] == 100 and
              row["light"]["lost"] <= row["direct"]["lost"] + 1, family)
    verify_steady(doc, read, rate)
    check(rate("ui-traffic", doc["ui_traffic"]), "页面联测")
    ui = read("ui")
    caps = ui["capabilities"]
    check(caps["iface"] == "wlan2" and caps["sameInterface"] and caps["refreshed"]
          and caps["matchedReadback"] and caps["matchedQueues"] and caps["htb"]
          and {"capabilities-320", "capabilities-390"} <= {p["label"] for p in ui["pages"]},
          "设置页重测及同一接口读回")
    check(ui == doc["ui"] and not ui["errors"] and ui["quicHandshakes"] == "0" and
          ui["renameReadback"] and "命中" in ui["limitEvidence"] and ui["liveDownMBps"] > .1 and
          ui["apiResponses"] and all(p["width"] <= p["viewport"] + 1 for p in ui["pages"]), "页面检查")
    live = read("ui-samples")
    counts = [s["rx_bytes"] for s in live if s["rx_bytes"] is not None]
    check(len(live) == 13 and len(counts) >= 2 and counts[-1] > counts[0] and
          max(s["rx_bps"] for s in live) == doc["live_peak_down_Bps"] > 100000,
          "真实下载实时速率")
    ping("restart", doc["recovery"]["during_restart"], 4)
    stops = read("stop")
    check([x["step"] for x in stops[-3:]] == ["before_cleanup_1", "before_cleanup_2", "clean"]
          and all(not x["locked"] and not x["v6_locked"] for x in stops[-3:]),
          "重复清理前后的流控与 IPv6 同步锁")
    recovery = doc["recovery"]
    check(recovery["cleanup_passes"] == 2 and recovery["preserved_rule"] and
          recovery["during_restart"]["lost"] == 0 and recovery["ipv4_ipv6_reachable"] and
          0 < recovery["observed_new_pid_s"] <= recovery["observed_fresh_capture_s"] <= 22 and
          doc["dpi_reload"]["tls_matches"] > 0, "恢复和重载")
    rebind = read("rebind")
    check(rebind == doc["dpi_rebind"] and rebind["same_process"]
          and rebind["paused_http"] == 202 and rebind["paused"]["status"] == "pending_sync"
          and rebind["paused"]["steps"]["binding"] == "pending" and rebind["off"]["mode"] == "disabled"
          and rebind["forwarding_https_200"] == 5 and rebind["resumed_http"] == 200
          and rebind["resumed"]["steps"]["binding"] == "verified" and rebind["on"]["events"] > 0
          and rebind["after_rebind"]["events"] > rebind["on"]["events"], "暂停、恢复采集与接口重绑")
    control = doc["control"]
    check([p["mode"] for p in control["modes"]] == ["compat", "precise", "compat"], "全局切档")
    counters = control["device_counters_bytes"]
    for iface in ("wlan2", "ifb0"):
        first, pinged, repeated = [counters[k][iface] for k in ("before", "after_ping", "after_same_rule")]
        check(first[0] == pinged[0] == repeated[0] and first[1] < pinged[1] <= repeated[1], iface)
    print(env["module"]["version"], "接收速率、延迟、稳态样本与摘要一致")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        verify(Path(sys.argv[1]))
    elif len(sys.argv) == 3 and sys.argv[2] in ("stacked", "steady"):
        verify(Path(sys.argv[1]), sys.argv[2])
    else:
        raise SystemExit("用法 python3 verify.py 报告目录 [stacked|steady]")
