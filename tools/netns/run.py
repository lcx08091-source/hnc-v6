"""必须从 ./tools/netns/run.sh 进入，失败时保留原始样本并返回非零值。"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

from measure import ping, rates, transfer
from recovery import drain, rebind, recover
from sandbox import OUT, Sandbox, require, write
from shaping import control, reload_rules
from steady import steady


def ui_sample(lab, start):
    live = lab.api("live?devices=1")
    device = next(d for d in live["devices"] if d["mac"].lower() == lab.mac)
    sample = {k: live[k] for k in ("online", "rx_bps", "tx_bps")}
    sample.update({k: device.get(k) for k in ("rx_bytes", "tx_bytes")})
    activity = Path("run/activity.json")
    if activity.is_file():
        state = json.loads(activity.read_text())
        sample["activity"] = {k: state.get(k) for k in
                              ("known", "webui_active", "hotspot_active", "clients_online")}
    sample["time_s"] = round(time.monotonic() - start, 3)
    return sample


def ui_transfer(lab):
    samples = []
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = pool.submit(transfer, lab, 4, "down", "TCP", 20, 4, "ui-traffic")
        for index in range(13):
            time.sleep(max(0, start + index - time.monotonic()))
            samples.append(ui_sample(lab, start))
        record, _ = job.result()
    write("ui-samples.json", samples)
    require(record["passed"], "浏览器联测接收速率异常")
    return record, samples


def run(mode):
    require(mode in ("smoke", "layout", "renew", "rates", "steady", "ui", "control", "recovery", "drain", "stacked", "multiport", "full"), "未知测试组")
    lab = Sandbox()
    result = {"started_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "suite": mode, "environment": lab.info, "completed": False}
    try:
        if mode in ("rates", "full"):
            result["method"] = {
                "seconds_per_transfer": 12, "excluded_start_s": 2, "receiver": "iperf3 -s",
                "udp_offered_factor": 1.05, "udp_payload_bytes": 1200,
                "tolerance_percent": 15, "max_attempts": 2,
                "light_delta_ms": 5, "saturated_p95_ms": 250, "recovery_window_s": 2}
            result["latency"] = {f"v{ip}": {"direct": ping(lab, f"direct-v{ip}", ip)}
                                 for ip in (4, 6)}
        if mode == "renew":
            os.environ["HNC_V6_GRACE"] = "12"
        lab.boot()
        if mode not in ("stacked", "multiport"):
            lab.limit(20)
        lab.start_tls()
        write("info.json", lab.info)
        if mode == "multiport":
            from multiport import multiport
            multiport(lab, result)
        if mode == "stacked":
            from shaping import stacked
            stacked(lab, result)
        if mode in ("control", "full"):
            result["control"] = control(lab)
            result["dpi_reload"] = reload_rules(lab)
            result["dpi_rebind"] = rebind(lab)
        if mode == "renew":
            from renewal import renew
            result["renewal"] = renew(lab)
        if mode == "smoke":
            row, _ = transfer(lab, 4, "down", "TCP", 20, 4, "smoke")
            result["probe"] = row
            require(row["passed"], "快速检查未通过")
        if mode in ("rates", "full"):
            rates(lab, result)
        if mode == "layout":
            sp.run(["node", "/lab/browser.cjs", "layout"], check=True, timeout=60)
            result["layout"] = json.loads((OUT / "ui.json").read_text())
        if mode in ("ui", "full"):
            lab.limit(20)
            lab.get_tls()
            with sp.Popen(["node", "/lab/browser.cjs", "ui"]) as browser:
                end = time.monotonic() + 35
                while not Path("/tmp/start-transfer").exists():
                    require(time.monotonic() < end and browser.poll() is None, "页面未建立核验基线")
                    time.sleep(.1)
                result["ui_traffic"], samples = ui_transfer(lab)
                result["live_peak_down_Bps"] = max(s["rx_bps"] for s in samples)
                counts = [s["rx_bytes"] for s in samples if s["rx_bytes"] is not None]
                require(len(counts) >= 2 and counts[-1] > counts[0] and
                        result["live_peak_down_Bps"] > 100000, "联测下载未触发实时速率变化")
                lab.get_tls()
                # 设置页主动复测有独立的 45 秒时限。传输已经结束，单次测速窗口保持 12 秒。
                require(browser.wait(timeout=105) == 0, "浏览器检查未通过")
            result["ui"] = json.loads((OUT / "ui.json").read_text())
        if mode in ("steady", "full"):
            result["steady"] = steady(lab)
        lab.check()
        if mode == "drain":
            result["drain"] = drain(lab)
        if mode in ("recovery", "full"):
            result["recovery"] = recover(lab)
        lab.stop()
        result["completed"] = True
    finally:
        result["finished_utc"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        write("sla_result.json", result)
        for name in ("watchdog", "tc", "dpid", "dpid_launcher", "v6_sync"):
            path = Path("logs", name + ".log")
            if path.is_file():
                (OUT / (name + ".log")).write_bytes(path.read_bytes())
        # 退出即销毁整个 PID/网络命名空间，故障期间不在外部做兜底清理。
    print("完成", mode, result["finished_utc"])


if __name__ == "__main__":
    run(sys.argv[1])
