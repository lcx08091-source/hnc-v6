"""同一客户端新增、正常撤回和重新取得一个 IPv6 地址。"""
import ipaddress
import json
import os
from pathlib import Path
import time
from sandbox import CLIENT, SERVER, call, ip, require, write


def renew(lab):
    extra = "2001:db8:1::6"
    grace = int(os.environ["HNC_V6_GRACE"])
    path = Path("run/v6", lab.mac)
    observations = []
    start = time.monotonic()

    def snapshot():
        if not path.exists():
            return {}
        pairs = path.read_text().splitlines()[1:]
        return {str(ipaddress.IPv6Address(addr)): int(stamp)
                for addr, stamp in (line.split() for line in pairs if line.strip())}

    def record(label):
        rows = snapshot()
        event = {"label": label, "time_s": round(time.monotonic() - start, 3),
                 "addresses": rows, "uptime_s": float(Path("/proc/uptime").read_text().split()[0])}
        observations.append(event)
        write("renewal.json", observations)
        print(label, event)
        return rows

    def await_address(present, limit):
        end = time.monotonic() + limit
        while time.monotonic() < end:
            lab.check()
            rows = snapshot()
            if CLIENT[6] in rows and (extra in rows) == present:
                return
            time.sleep(.2)
        record("未达预期")
        raise RuntimeError("IPv6 受管快照未按时更新")

    def attach():
        call(*lab.client, "ip", "-6", "addr", "add", extra + "/64", "dev", "client", "nodad")
        call(*lab.client, "ping", "-6", "-I", extra, "-n", "-c", "2", "-i", ".2",
             "-W", "1", SERVER[6])
        rows = json.loads(call("ip", "-6", "-j", "neigh", "show", "dev", "wlan2"))
        require(any(r["dst"] == extra and r["lladdr"] == lab.mac for r in rows), "新地址归属不符")

    def detach():
        call(*lab.client, "ip", "-6", "addr", "del", extra + "/64", "dev", "client")
        # 只删除这次附加地址的实验邻居项，产生实际的内核撤回事件。
        ip("-6", "neigh", "del", extra, "dev", "wlan2")

    lab.reachable()
    time.sleep(2.2)
    record("原地址")
    attach()
    await_address(True, 9)
    current = record("双地址")
    detach()
    time.sleep(2)
    require(extra in record("撤回后两秒"), "未等到宽限截止")
    lab.reachable()
    await_address(False, grace + 4)
    record("宽限回收")
    delay = observations[-1]["uptime_s"] - current[extra]
    require(grace <= delay <= grace + 5, "宽限复核未按开机秒执行")
    attach()
    await_address(True, 9)
    revived = record("重新分配")
    detach()
    time.sleep(2)
    attach()
    record("宽限内回归")
    # 跨过上次的到期时刻。期间持续检查两项归属，不能短暂误删后再补。
    until = time.monotonic() + grace + 1
    while time.monotonic() < until:
        lab.check()
        rows = snapshot()
        require(extra in rows and CLIENT[6] in rows, "回归后地址意外消失")
        time.sleep(.25)
    final = record("原期限之后")
    require(final[extra] > revived[extra], "回归后未收到新的地址时间戳")
    lab.reachable()
    return {"grace_s": grace, "removed_after_stamp_s": round(delay, 3),
            "both_families_reachable": True, "observations": observations}
