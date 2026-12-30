"""按控制面回执和独立内核读数双重核对，不以配置代替测速。"""
import math
from pathlib import Path
import re
from sandbox import call, require, write


def stacked(lab, result):
    """单设备上下行分离。先只开总控，再加设备、切单向、关总控、重开总控。"""
    from measure import transfer
    result["measurements"] = []
    for case, family, down, up, device in (
            ("global", 4, 10, 10, 0), ("added", 6, 10, 10, 20),
            ("down", 4, 10, 0, 20), ("up", 6, 0, 10, 20),
            ("removed", 4, 0, 0, 20), ("reapplied", 4, 10, 10, 20)):
        if case == "added":
            lab.limit(device, shared=True)
        else:
            options = dict(enabled="true", autorate_enabled="false",
                           rate_down=f"{down}mbit" if down else "0", rate_up=f"{up}mbit" if up else "0")
            if not down and not up:
                options = dict(enabled="false")
            reply = lab.action("global_shaper_set", **options)
            require(reply.get("status") == "verified", "总控状态未核实 " + case)
        for direction, target, iface in (("down", down, "wlan2"), ("up", up, "ifb0")):
            label = case + "-" + direction
            actual = call("tc", "-s", "class", "show", "dev", iface)
            Path("/out", label + ".classes").write_text(actual + "\n")
            cap = "10Mbit" if target else "1Gbit"
            require(re.search(rf"^class htb 1:1 root .*rate {cap} ceil {cap}\b", actual, re.M),
                    "总控与本轮接口不一致 " + label)
            if device:
                floor = "512bit" if target else f"{device}Mbit"
                require(re.search(rf"^class htb 1:(?!9999\b)[0-9a-f]+ parent 1:1 .*"
                                  rf"rate {floor} ceil {device}Mbit\b", actual, re.M),
                        "单设备保底或上限不正确 " + label)
            row = {"phase": case, "attempts": []}
            result["measurements"].append(row)
            for attempt in (1, 2):
                sample, _ = transfer(lab, family, direction, "TCP", target or device,
                                     4, f"{label}-{attempt}")
                row["attempts"].append(sample)
                write("sla_result.json", result)
                print(label, sample["mbps"], "Mbps", flush=True)
                if sample["passed"]:
                    break
            require(sample["passed"], "接收速率不符合目标 " + label)
    require(lab.action("global_shaper_set", enabled="false").get("status") == "verified",
            "最终撤销总控失败")
    require(lab.action("rule_clear", mac=lab.mac)["status"] == "applied", "设备撤限失败")
    lab.reachable()


def root_classes(expected_speed, expected_kib):
    # tc 以传输时间表示桶深。整微秒再转内核时钟刻度，两次向下取整，
    # 默认 1 Gbit/s 的 200 KiB 在有些内核上会读作 204744 字节。
    a, b, resolution = [int(x, 16) for x in Path("/proc/net/psched").read_text().split()[:3]]
    ticks_per_us = a / b * resolution / 1e6
    bytes_per_us = {"10Mbit": 1.25, "1Gbit": 125}[expected_speed]
    target = expected_kib * 1024
    min_ticks = math.floor(math.floor(target / bytes_per_us) * ticks_per_us)
    low = math.floor(min_ticks / ticks_per_us * bytes_per_us)
    high = math.ceil(math.ceil(target / bytes_per_us * ticks_per_us) / ticks_per_us * bytes_per_us)
    readback = {}
    for dev in ("wlan2", "ifb0"):
        classes = call("tc", "class", "show", "dev", dev)
        root = next(line for line in classes.splitlines() if line.startswith("class htb 1:1 root "))
        buckets = [int(size) * (1024 if unit == "Kb" else 1)
                   for size, unit in re.findall(r"\bc?burst (\d+)(Kb|b)\b", root)]
        require(f"rate {expected_speed} ceil {expected_speed} " in root and
                len(buckets) == 2 and all(low <= n <= high for n in buckets),
                f"{dev} 全局整形不匹配 {root}")
        readback[dev] = root
    return readback


def class_bytes():
    values = {}
    for dev in ("wlan2", "ifb0"):
        classes = call("tc", "-s", "class", "show", "dev", dev)
        mark, count = re.findall(r"^class htb 1:([0-9a-f]+) parent 1:1 .*rate 20Mbit .*\n"
                                 r"\s*Sent (\d+) bytes", classes, re.M)[0]
        values[dev] = (mark, int(count))
    return values


def control(lab):
    results = {}
    for mode, burst in (("compat", 25), ("precise", 10), ("compat", 25)):
        saved = lab.action("qos_set", mode=mode)
        require(saved["status"] == "pending_sync" and saved["steps"]["config"] == "verified",
                "档位保存未确认")
        reply = lab.action("global_shaper_set", enabled="true", autorate_enabled="false",
                           rate_up="10mbit", rate_down="10mbit")
        require(reply["status"] == "verified", f"双向读回不完整 {reply}")
        results.setdefault("modes", []).append({"mode": mode, "classes": root_classes("10Mbit", burst)})
    reply = lab.action("global_shaper_set", enabled="false")
    require(reply["status"] == "verified", "全局复位未确认")
    results["reset"] = root_classes("1Gbit", 200)
    lab.limit(20)
    before = class_bytes()
    lab.reachable()
    after = class_bytes()
    lab.limit(20)
    repeated = class_bytes()
    for iface in before:
        require(before[iface][0] == after[iface][0] == repeated[iface][0] and
                0 < after[iface][1] - before[iface][1] and repeated[iface][1] >= after[iface][1],
                f"{iface} 重设限速时计数不连续或交互报文未计入")
    results["device_counters_bytes"] = {"before": before, "after_ping": after,
                                          "after_same_rule": repeated}
    return results


def reload_rules(lab):
    """保存、通知与实际采用分别核实，使用本次生成的证书和真实 HTTPS 客户端。"""
    import json
    import time

    marker = "netns-files-650"
    rules = {"rules_version": marker, "rules": [
        {"id": "netns_files", "name": "Files", "category": "other", "suffixes": ["files.hnc.test"]}]}
    pid = lab.worker_pid()
    evidence = {}
    for add in (True, False):
        start = time.monotonic()
        receipt = (lab.api("dpi_rules", {"rules": json.dumps(rules)})
                   if add else lab.action("dpi_rules_reset"))
        require(receipt.get("ok") and "reload_notification=sent; activation=pending" in
                receipt.get("detail", ""), f"通知回执异常 {receipt}")
        while time.monotonic() - start < 17:
            lab.get_tls()
            state = lab.api("dpi_state")["state"]
            version = state.get("l3_rule_version", "")
            if (version and (marker in version) == add and state.get("capture_available")
                    and pid == lab.worker_pid()):
                matches = [row for row in state.get("top_apps", []) if row["id"] == "netns_files"]
                if add and not matches:
                    time.sleep(.5)
                    continue
                if add:
                    evidence["tls_matches"] = matches[0]["count"]
                    require(evidence["tls_matches"] > 0, "导入后没有匹配本地 HTTPS")
                evidence["applied_s" if add else "removed_s"] = round(time.monotonic() - start, 3)
                break
            time.sleep(.5)
        else:
            raise RuntimeError("DPI 进程未确认更新")
    return evidence
