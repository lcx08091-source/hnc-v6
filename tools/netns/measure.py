"""真实接收端按整秒报告。区间均值按字节和持续时间加权。"""
import json
import math
import re
import subprocess as sp
import time
from sandbox import CLIENT, SERVER, OUT, call, require, write


def percentile(values, q=95):
    require(values, "缺少样本")
    return sorted(values)[math.ceil(len(values) * q / 100) - 1]


def ping(lab, label, family=4, count=100):
    result = sp.run([*lab.client, "ping", "-n", "-c", str(count), "-i", "0.05",
                     "-W", "1", SERVER[family]], stdout=sp.PIPE, text=True,
                    timeout=count * .05 + 5)
    (OUT / f"{label}.ping").write_text(result.stdout)
    times = [float(v) for v in re.findall(r"time=([0-9.]+) ms", result.stdout)]
    require(result.returncode == 0 and 0 < len(times) <= count and
            f"{count} packets transmitted" in result.stdout, label + " 无有效延时样本")
    return dict(sent=count, received=len(times), lost=count-len(times),
                p50_ms=percentile(times, 50), p95_ms=percentile(times), max_ms=max(times))


def receiver_summary(report, duration, streams, proto):
    start = report["start"]["test_start"]
    require("error" not in report and start["num_streams"] == streams and
            start["protocol"] == proto and start["duration"] == duration,
            "接收端角色或并发流数不符")
    samples = [i["sum"] for i in report["intervals"]]
    # 以区间序号剔除前两秒，避免 1.99999 秒边界造成随机少取一秒。
    selected = samples[2:duration]
    require(len(selected) == duration - 2 and abs(selected[0]["start"] - 2) <= .25 and
            abs(selected[-1]["end"] - duration) <= .5 and
            all(.5 < s["seconds"] < 1.5 and not s["sender"] and not s["omitted"]
                for s in selected), "接收端稳态区间异常")
    elapsed = sum(s["seconds"] for s in selected)
    size = sum(s["bytes"] for s in selected)
    value = dict(mbps=round(size * 8 / elapsed / 1e6, 4), bytes=size, seconds=round(elapsed, 6))
    if proto == "UDP":
        end = report["end"]["sum_received"]
        value["udp_lost_percent_total"] = round(end["lost_percent"], 3)
    return value


def transfer(lab, family, direction, proto, rate, streams, label, loaded=False, seconds=12, *, peer=None):
    # 两个方向均用普通客户端正向发送，iperf3 -s 始终是接收者。
    client, addresses = peer if peer is not None else (lab.client, CLIENT)
    if direction == "up":
        tx, rx, dst = client, lab.server, SERVER[family]
    else:
        tx, rx, dst = lab.server, client, addresses[family]
    opt = ["-l", "4K"] if proto == "TCP" else [
        "-u", "-b", str(int(rate * 1_050_000)), "-l", "1200"]
    receive = [*rx, "iperf3", "-s", "-1", "-J", "-B", dst]
    send = [*tx, "iperf3", "-c", dst, "-J", "-P", str(streams), "-t", str(seconds), *opt]
    # 用文件收集 JSON。百流场景可能超过默认管道缓冲区。
    rx_file, tx_file = "/tmp/receive.json", "/tmp/transmit.json"
    with open(rx_file, "w+") as receiver, open(tx_file, "w+") as sender:
        server = sp.Popen(receive, stdout=receiver)
        client = None
        try:
            time.sleep(.2)
            require(server.poll() is None, "iperf3 接收端启动失败")
            client = sp.Popen(send, stdout=sender)
            delay = {}
            if loaded:
                time.sleep(2)
                delay["saturated"] = ping(lab, label + "-loaded", family)
                require(client.poll() is None, "交互采样期间流量意外终止")
            require(client.wait(timeout=seconds + 5) == 0 and server.wait(timeout=5) == 0,
                    "iperf3 未正常结束")
            if loaded:
                delay["recovery"] = ping(lab, label + "-recover", family, 40)
        finally:
            for p in (client, server):
                if p is not None and p.poll() is None:
                    p.kill()
                    p.wait()
        receiver.seek(0)
        raw = json.load(receiver)
    # 保存每条流实际的接收和发送地址，避免只凭文件名推断协议族与方向。
    # 只保留本次实验的两端地址，不带端口、系统信息和其他连接标识。
    peers = [{k: peer[k] for k in ("local_host", "remote_host")}
             for peer in raw["start"]["connected"]]
    src = addresses[family] if direction == "up" else SERVER[family]
    require(len(peers) == streams and all(p["local_host"] == dst and p["remote_host"] == src
                                          for p in peers), "接收端报告的地址不符合本次方向")
    raw["start"] = {k: raw["start"][k] for k in ("version", "test_start")}
    raw["start"]["connected"] = peers
    write(label + ".json", raw)
    measured = receiver_summary(raw, seconds, streams, proto)
    measured.update(protocol=proto, streams=streams, direction=direction, ip=family,
                    target_mbps=rate, error_pct=round((measured["mbps"] / rate - 1) * 100, 3))
    measured["passed"] = abs(measured["error_pct"]) <= 15
    return measured, delay


def rates(lab, results):
    results["throughput"] = []
    latency = results["latency"]
    for rate in (1, 20, 100):
        lab.limit(rate)
        if rate == 20:
            for family in (4, 6):
                base = latency[f"v{family}"]["direct"]
                light = ping(lab, f"light-v{family}", family)
                delta = round(light["p95_ms"] - base["p95_ms"], 4)
                latency[f"v{family}"].update(light=light, p95_delta_ms=delta)
        for family in (4, 6):
            for direction in ("down", "up"):
                for proto in ("TCP", "UDP"):
                    streams = 1 if proto == "UDP" else 100 if rate == 100 else 4
                    loaded = rate == 20 and proto == "TCP"
                    name = f"v{family}-{rate}-{direction}-{proto}"
                    attempts = []
                    for attempt in (1, 2):
                        lab.check()
                        lab.get_tls()
                        key = f"{name}-{attempt}"
                        item, delay = transfer(lab, family, direction, proto, rate, streams, key, loaded)
                        if delay:
                            item["latency"] = delay
                            item["passed"] &= delay_ok(delay, latency[f"v{family}"]["direct"])
                        print(key, item, flush=True)
                        attempts.append(item)
                        write(name + "-attempts.json", attempts)
                        if item["passed"]:
                            break
                    results["throughput"].append(dict(name=name, attempts=attempts))
                    if delay:
                        latency[f"v{family}"][direction] = delay
                    write("measurements.json", results)
    for values in latency.values():
        require(values["p95_delta_ms"] <= 5 and
                values["light"]["lost"] <= values["direct"]["lost"] + 1, "轻载时延超出门槛")
    require(all(s["attempts"][-1]["passed"] for s in results["throughput"]), "速率或交互未通过")


def delay_ok(delay, base):
    loaded, recovery = delay["saturated"], delay["recovery"]
    return (loaded["p95_ms"] <= 250 and loaded["lost"] <= 2 and
            recovery["p95_ms"] <= base["p95_ms"] + 5 and recovery["lost"] == 0)
