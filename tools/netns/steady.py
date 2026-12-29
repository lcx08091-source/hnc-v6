"""三分钟混合负载，按真实进程记录资源、API 与浏览器前台延迟。"""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from statistics import median
import subprocess as sp
import time

from measure import percentile, transfer
from sandbox import OUT, require, write


def process_sample(pid):
    directory = Path("/proc", str(pid))
    status = dict(l.split(":", 1) for l in (directory / "status").read_text().splitlines())
    return {"rss_kib": int(status["VmRSS"].split()[0]),
            "fds": len(list((directory / "fd").iterdir()))}


def memory_summary(samples):
    summary = {}
    for name in samples[0]["processes"]:
        by_minute = [[s["processes"][name] for s in samples if s["time_s"] // 60 == i]
                     for i in range(3)]
        require(min(map(len, by_minute)) >= 10, "内存样本不足")
        stat = {}
        for key in ("rss_kib", "fds"):
            seq = [median(x[key] for x in values) for values in by_minute]
            stat[key + "_median"] = seq
            stat[key + "_peak"] = max(s["processes"][name][key] for s in samples)
            stat[key + "_delta_last"] = seq[-1] - seq[-2]
        summary[name] = stat
    return summary


def load(lab, start):
    transfers = []
    for index in range(12):
        time.sleep(max(0, start + 15 * index - time.monotonic()))
        family = 4 if index % 4 < 2 else 6
        proto = "TCP" if index % 2 == 0 else "UDP"
        direction = "up" if index % 3 == 1 else "down"
        flow_count = 4 if proto == "TCP" else 1
        record, _ = transfer(lab, family, direction, proto, 20, flow_count, f"mix-{index:02}")
        transfers.append(record)
        require(record["passed"], f"混合负载接收速率异常 {record}")
    return transfers


def monitor(lab, browser, start):
    samples = []
    first_pid = lab.worker_pid()
    for tick in range(180):
        time.sleep(max(0, start + tick - time.monotonic()))
        lab.check()
        require(browser.poll() in (0, None), "浏览器提前退出")
        observed = {"time_s": round(time.monotonic() - start, 3), "api_ms": {}}
        if not tick % 3:
            lab.get_tls()
            pids = {name: p.pid for name, p in lab.services.items()}
            pids["hnc_dpid"] = lab.worker_pid()
            require(pids["hnc_dpid"] == first_pid, "稳态期间 DPI 意外换代")
            observed["processes"] = {name: process_sample(pid) for name, pid in pids.items()}
        for key in ("health", "devices", "dpi_state"):
            t = time.perf_counter()
            payload = lab.api(key)
            observed["api_ms"][key] = round((time.perf_counter() - t) * 1000, 3)
            if key == "health":
                require(payload["status"] == "ok" and not payload["watchdog_passive"], "健康状态异常")
            elif key == "devices":
                require(lab.mac in json.dumps(payload), "设备从名册意外消失")
            else:
                state = payload["state"]
                require(state.get("capture_available") and state.get("interface") == "wlan2",
                        "热点 DPI 采集中断")
                observed["tls_events"] = state["stats"]["tls_events"]
        samples.append(observed)
        if tick % 15 == 14:
            write("steady-samples.json", samples)
    time.sleep(max(0, start + 180 - time.monotonic()))
    return samples


def steady(lab):
    lab.limit(20)
    lab.get_tls()
    with sp.Popen(["node", "/lab/browser.cjs", "steady"]) as browser:
        end = time.monotonic() + 25
        while not Path("/tmp/browser-ready").exists():
            require(browser.poll() is None and time.monotonic() < end, "浏览器未就绪")
            time.sleep(.05)
        start = time.monotonic()
        with ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(load, lab, start)
            samples = monitor(lab, browser, start)
            duration = time.monotonic() - start
            transfers = job.result()
        require(browser.wait(timeout=10) == 0, "前台页面检查失败")
    require(180 <= duration < 195 and samples[-1]["tls_events"] > samples[0]["tls_events"],
            "稳态时长或握手增量异常")
    memory = memory_summary([s for s in samples if "processes" in s])
    api = {}
    for key in samples[0]["api_ms"]:
        timings = [s["api_ms"][key] for s in samples]
        api[key] = {"count": len(timings), "p50_ms": percentile(timings, 50),
                    "p95_ms": percentile(timings), "max_ms": max(timings)}
    result = {"seconds": round(duration, 3), "poll": api, "memory": memory,
              "tls_events_delta": samples[-1]["tls_events"] - samples[0]["tls_events"],
              "transfers": len(transfers), "mbps_range": [
                  min(t["mbps"] for t in transfers), max(t["mbps"] for t in transfers)],
              "browser": json.loads((OUT / "live.json").read_text())}
    write("steady-load.json", transfers)
    write("steady-result.json", result)
    require(all(d["p95_ms"] <= 250 and d["max_ms"] < 2000 for d in api.values()), "API 延迟异常")
    require(all(d["rss_kib_delta_last"] <= 8192 and d["fds_delta_last"] <= 4
                for d in memory.values()), "末分钟内存或文件描述符增量需复核")
    return result
