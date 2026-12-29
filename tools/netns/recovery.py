"""仅对本次沙盒中从属当前 C 启动器的 DPI 进程做一次异常终止和自动恢复验证。"""
import os
from pathlib import Path
import re
import signal
import time
from measure import ping
from sandbox import call, require, script


def recover(lab):
    lab.limit(20)
    old = lab.worker_pid()
    # 打开稳定的进程引用后再次核对归属。PID 复用时不向替代者发送信号。
    fd = os.pidfd_open(old)
    try:
        require(old == lab.worker_pid(), "DPI 存活代际改变")
        start = time.monotonic()
        signal.pidfd_send_signal(fd, signal.SIGKILL)
    finally:
        os.close(fd)
    during = ping(lab, "restart", count=20)
    lab.reachable()
    while time.monotonic() - start <= 15:
        lab.check()
        try:
            if old != lab.worker_pid():
                break
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(.05)
    else:
        raise RuntimeError("C 启动器未恢复 DPI 进程")
    restart = time.monotonic() - start
    observed_ns = time.time_ns()
    while time.monotonic() - start <= 22:
        lab.get_tls()
        state = lab.api("dpi_state").get("state") or {}
        path = Path("run/dpi_state.json")
        if (path.exists() and path.stat().st_mtime_ns > observed_ns and
                state.get("capture_available") and state["stats"]["tls_events"] > 0 and
                state.get("interface") == "wlan2"):
            break
        time.sleep(.45)
    else:
        raise RuntimeError("DPI 未恢复采集")
    captured = time.monotonic() - start
    for iface in ("wlan2", "ifb0"):
        require(re.search(r"rate 20Mbit\b", call("tc", "class", "show", "dev", iface)),
                "恢复后原策略丢失")
    result = lab.action("rule_clear", mac=lab.mac)
    require(result["status"] == "applied", "规则撤销不完整")
    for iface in ("wlan2", "ifb0"):
        rows = call("tc", "class", "show", "dev", iface)
        require(set(re.findall(r"^class htb 1:(\w+)", rows, re.M)) == {"1", "9999"},
                "存在残留设备队列")
    # 控制接口读回后，等待已排队的同步写结束。不能删除或伪造锁。
    busy = Path("run/tc_action.lock")
    deadline = time.monotonic() + 5
    while busy.exists() and time.monotonic() < deadline:
        time.sleep(.05)
    require(not busy.exists(), "规则撤销后控制锁仍被持有")
    lab.stop()
    for _ in range(2):
        require(not busy.exists(), "写者停止后控制锁未释放")
        script("tc_manager", "cleanup", "wlan2")
        script("iptables_manager", "cleanup", "wlan2")
        require("ifb0" not in os.listdir("/sys/class/net") and not
                call("tc", "class", "show", "dev", "wlan2"), "残留整形对象")
        for command in ("iptables-save", "ip6tables-save"):
            require("HNC" not in call(command), "残留 HNC 规则")
        lab.reachable()
    require(during["lost"] == 0, "进程恢复期间转发丢包")
    return {"terminated": "hnc_dpid", "signal": "SIGKILL", "supervisor": "hnc_launcher",
            "observed_new_pid_s": round(restart, 3), "observed_fresh_capture_s": round(captured, 3),
            "during_restart": during, "preserved_rule": True, "cleanup_passes": 2,
            "ipv4_ipv6_reachable": True}
