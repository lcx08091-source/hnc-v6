"""普通用户运行 python3 test/sim/shared_shell650.py <新目录>。仅在空白 Linux netns 内执行。"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def call(*args, timeout=12):
    return sp.check_output(args, text=True, timeout=timeout).strip()


def net(pid="self"):
    return os.readlink(f"/proc/{pid}/ns/net")


def enter():
    if os.geteuid() != 0:
        os.environ["HNC_HOST_NET"] = net()
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--mount", "--net",
                              "--pid", "--fork", "--kill-child", "--mount-proc", "--propagation",
                              "private", "sh", "-ec", 'mount -t sysfs -o ro sysfs /sys; exec python3 -B "$@"',
                              "--", *sys.argv])
    uid_map = Path("/proc/self/uid_map").read_text().split()
    require(os.getpid() == 1 and len(uid_map) == 3 and uid_map[0] == "0" and
            int(uid_map[1]) > 0 and uid_map[2] == "1" and os.environ.get("HNC_HOST_NET") and
            os.environ["HNC_HOST_NET"] != net(), "必须先隔离用户、进程和网络")
    require(len(call("ip", "-o", "link").splitlines()) == 1 and
            os.listdir("/sys/class/net") == ["lo"] and not call("ip", "route", "show", "default") and
            not call("ip", "-6", "route", "show", "default"), "存在外部设备或默认路由")


def snapshot(out, name, dev):
    data = call("tc", "-s", "-d", "class", "show", "dev", dev)
    (out / f"{name}-{dev}.txt").write_text(data + "\n")
    return data


def throughput(out, peer, phase, up, shared):
    dev = "ifb0" if up else "wlan2"
    expected = 10 if shared else 20
    before = snapshot(out, phase + "-before", dev)
    sender, receiver = (peer, []) if up else ([], peer)
    dest = "192.168.43.1" if up else "192.168.43.5"
    with sp.Popen([*receiver, "iperf3", "-s", "-1", "-B", dest, "-J"], stdout=sp.PIPE, text=True) as srv:
        try:
            time.sleep(.25)
            tx = call(*sender, "iperf3", "-c", dest, "-P", "2", "-b", "15M", "-t", "12",
                      "-l", "4K", "-J", timeout=20)
            rx = srv.communicate(timeout=5)[0]
        finally:
            if srv.poll() is None:
                srv.kill()
                srv.wait()
    (out / f"{phase}-tx.json").write_text(tx + "\n")
    (out / f"{phase}-rx.json").write_text(rx)
    report = json.loads(rx)
    require(srv.returncode == 0 and "error" not in report and len(report["start"]["connected"]) == 2,
            "接收端未正常完成双流传输")
    samples = [item["sum"] for item in report["intervals"][2:12]]
    require(len(samples) == 10 and abs(samples[0]["start"] - 2) < .25 and
            abs(samples[-1]["end"] - 12) < .5 and
            all(not s["sender"] and not s["omitted"] and s["bytes"] > 0 for s in samples),
            "接收端的十秒稳态样本不完整")
    mbps = sum(s["bytes"] for s in samples) * 8e-6 / sum(s["seconds"] for s in samples)
    after = snapshot(out, phase + "-after", dev)
    counter = re.compile(r"^class htb (1:[0-9a-f]+) .*\n\s*Sent (\d+) bytes", re.MULTILINE)
    a, b = dict(counter.findall(before)), dict(counter.findall(after))
    deltas = {k: int(b[k]) - int(a[k]) for k in a if k in b}
    hits = ["1:1", "1:5"] if up else ["1:1", "1:5", "1:9e05"]
    require(all(deltas[k] > 0 for k in hits), "未命中预期设备或应用子类")
    result = dict(phase=phase, target_mbps=expected, receiver_mbps=round(mbps, 4),
                  error_pct=round((mbps / expected - 1) * 100, 3), class_bytes=deltas)
    print(result, flush=True)
    require(abs(mbps / expected - 1) <= .15, "稳态接收速率不达标")
    return result


def exercise(out, peer):
    root = Path(os.environ["HNC_DIR"])
    manager = ["sh", str(root / "bin/tc_manager.sh")]

    def apply(*args):
        result = call(*manager, *args)
        print(result, flush=True)
        return result

    call("ip", "link", "add", "wlan2", "type", "veth", "peer", "name", "station", "netns", peer[-1])
    for where, link, address in (([], "wlan2", "192.168.43.1/24"), (peer, "station", "192.168.43.5/24")):
        call(*where, "ip", "link", "set", "lo", "up")
        call(*where, "ip", "link", "set", link, "up")
        call(*where, "ip", "addr", "add", address, "dev", link)
        call(*where, "ethtool", "-K", link, "gro", "off", "gso", "off", "tso", "off")
    call("ip", "link", "add", "ifb0", "type", "ifb")
    call("ip", "link", "set", "ifb0", "up")
    require("TC_INIT_MODE=full" in apply("init", "wlan2"), "缺少 IFB")
    require("LIMIT_VERIFY=verified" in apply("set_limit", "wlan2", "5", "20", "20", "192.168.43.5"),
            "设备限速读回失败")

    # 在 HNC 创建的设备类下建立真实应用与默认子队列，独立指定其保底、上限及量子。
    for args in (
        "class add dev wlan2 parent 1:5 classid 1:9001 htb rate 4Mbit ceil 4Mbit burst 16k cburst 16k quantum 30000",
        "class add dev wlan2 parent 1:5 classid 1:9e05 htb rate 16Mbit ceil 20Mbit burst 50k cburst 50k quantum 15000 prio 2",
        "qdisc replace dev wlan2 parent 1:9001 handle 9001: fq_codel",
        "qdisc replace dev wlan2 parent 1:9e05 handle 9e05: fq_codel",
        "filter add dev wlan2 parent 1:5 protocol all pref 1 handle 0x04000000/0xfc000000 fw flowid 1:9001",
        "filter add dev wlan2 parent 1:5 protocol all pref 9 u32 match u32 0 0 flowid 1:9e05",
        "class change dev wlan2 parent 1: classid 1:1 htb rate 2500mbit ceil 2500mbit burst 200k cburst 200k",
        "class add dev ifb0 parent 1:1 classid 1:abcd htb rate 11mbit ceil 11mbit burst 30k cburst 30k",
    ):
        call("tc", *args.split())

    def classes(stage):
        trees = {}
        for dev in ("wlan2", "ifb0"):
            data = call("tc", "-d", "class", "show", "dev", dev)
            (out / f"{stage}-{dev}.txt").write_text(data + "\n")
            trees[dev] = sorted(line.strip() for line in data.splitlines() if line.startswith("class htb "))
        return trees

    for missing in (False, True):
        suffix = "-missing" if missing else ""
        if missing:
            call("tc", "class", "del", "dev", "wlan2", "parent", "1:1", "classid", "1:9999")
        original = classes("original" + suffix)
        markers = {p.name: p.read_text() for p in (root / "run").glob("tc_class_owned_*")}
        trial = sp.run([*manager, "global_shaper_tune", "wlan2", "10mbit", "10mbit"],
                       text=True, stdout=sp.PIPE, timeout=12)
        print(trial.stdout.strip(), flush=True)
        require(trial.returncode != 0 and "GLOBAL_SHAPER=failed_restored" in trial.stdout,
                "上行外部保底超额时应恢复两方向")
        require(classes("restored" + suffix) == original, "回滚后 HTB 子树未精确恢复")
        require(markers == {p.name: p.read_text() for p in (root / "run").glob("tc_class_owned_*")},
                "回滚后原登记记录不一致")
    call("tc", "class", "del", "dev", "ifb0", "classid", "1:abcd")
    # 与原生端相同的下行 LAN 直通签名。它与受限设备共存，不能占用公网保底。
    for args in (
        "class add dev wlan2 parent 1:1 classid 1:fffe htb rate 2500Mbit ceil 2500Mbit burst 512k cburst 512k quantum 60000 prio 0",
        "qdisc add dev wlan2 parent 1:fffe handle fffe: fq_codel",
        "filter add dev wlan2 parent 1: protocol all pref 1 handle 0xfe0000/0xff0000 fw flowid 1:fffe",
    ):
        call("tc", *args.split())
    (out / "lan-filters.txt").write_text(call("tc", "filter", "show", "dev", "wlan2", "parent", "1:") + "\n")
    apply("global_shaper_tune", "wlan2", "1000mbit", "1000000kbit")
    for dev, rows in classes("gigabit").items():
        for cid in ("1:9999", "1:5"):
            require(any(row.startswith("class htb " + cid + " ") and " rate 512bit " in row for row in rows),
                    "显式千兆限速被误当撤销 " + dev + " " + cid)
    call("tc", "class", "del", "dev", "wlan2", "parent", "1:1", "classid", "1:9999")
    apply("global_shaper_tune", "wlan2", "10mbit", "10mbit")
    shared = classes("shared")
    require(any("1:9999 parent 1:1" in row and " rate 512bit " in row for row in shared["wlan2"]),
            "缺失默认类未重建")
    require(any("1:9001 parent 1:5" in row and "quantum 30000 rate 128bit ceil 4Mbit" in row
                for row in shared["wlan2"]), "应用子类保底未同步")
    require(any("1:fffe parent 1:1" in row and " rate 2500Mbit ceil 2500Mbit " in row
                for row in shared["wlan2"]), "局域网直通队列不应被改写")
    idx = Path("/sys/class/net/wlan2/ifindex").read_text().strip()
    call(*manager, "verify_budget", "wlan2", idx)
    samples = [throughput(out, peer, "shared-down", False, True), throughput(out, peer, "shared-up", True, True)]
    apply("global_shaper", "wlan2", "off")
    require(sp.run([*manager, "verify_budget", "wlan2", idx], timeout=12).returncode == 14,
            "独立根不得冒充已核验的共享总控")
    released = classes("released")
    require(not any(" rate 512bit " in row for rows in released.values() for row in rows), "撤销后残留保底")
    samples.append(throughput(out, peer, "released-down", False, False))
    require("LIMIT_VERIFY=verified" in apply("set_limit", "wlan2", "5", "6", "20", "192.168.43.5"),
            "独立模式下调限额未能读回")
    low = classes("device-only")["wlan2"]
    for cid in ("1:9001", "1:9e05"):
        require(any(row.startswith("class htb " + cid + " ") and " rate 3Mbit " in row for row in low),
                "子树总保底未跟随新的 6M 设备上限 " + cid)
    return samples


def run():
    require(len(sys.argv) == 2, __doc__)
    enter()
    out = Path(sys.argv[1])
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        shutil.copytree(Path(__file__).resolve().parents[2] / "bin", root / "bin")
        for folder in ["run", "data", "logs"]:
            (root / folder).mkdir()
        (root / "data/rules.json").write_text("{}\n")
        os.environ.update(HNC_DIR=name, HNC_SKIP_TC_SNAPSHOT="1", HNC_SKIP_INNER_V6_SYNC="1")
        with sp.Popen(["unshare", "--net", "sleep", "120"]) as child:
            try:
                for _ in range(100):
                    if net(child.pid) != net():
                        break
                    time.sleep(.01)
                peer = ["nsenter", "--net", "--target", str(child.pid)]
                require(len({net(child.pid), net(), os.environ["HNC_HOST_NET"]}) == 3 and
                        len(call(*peer, "ip", "-o", "link").splitlines()) == 1, "客户端网络未隔离")
                rows = exercise(out, peer)
                (out / "result.json").write_text(json.dumps(rows, indent=2) + "\n")
            finally:
                child.terminate()
                child.wait(timeout=2)
                shutil.copytree(root / "logs", out / "logs")


if __name__ == "__main__":
    run()
