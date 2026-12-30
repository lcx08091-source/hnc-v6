"""仅对本次沙盒中从属当前 C 启动器的 DPI 进程做一次异常终止和自动恢复验证。"""
import json
import os
from pathlib import Path
import re
import signal
import time
from measure import ping
from sandbox import call, require, script, write


def rebind(lab):
    """仅切换沙盒本轮采集配置，核对原进程、HTTP 状态、采集结果和转发。"""
    file = Path("etc/dpi_config.json")
    original = file.read_bytes()
    config = json.loads(original)
    require(not config.get("disable_capture"), "需要已开启的采集器")
    pid = lab.worker_pid()
    detail = {}

    def change(data):
        tmp = file.with_suffix(".next")
        tmp.write_bytes(data)
        tmp.replace(file)

    def wait_for(disabled, previous=0):
        start = time.monotonic()
        while time.monotonic() - start < 20:
            lab.get_tls()
            state = lab.api("dpi_state").get("state") or {}
            require(lab.worker_pid() == pid, "停采或重绑时意外更换进程")
            events = state.get("stats", {}).get("tls_events", 0)
            if (disabled and state.get("mode") == "disabled" and not state.get("capture_available")
                    or not disabled and state.get("capture_available") and state.get("interface") == "wlan2"
                    and state.get("mode") == "ok" and events > previous):
                return {"mode": state["mode"], "events": events, "s": round(time.monotonic() - start, 3)}
            time.sleep(.45)
        raise RuntimeError("DPI 状态未随配置更新")

    request = {"action": "dpi_rebind", "params": {}}
    try:
        change(json.dumps(dict(config, disable_capture=True)).encode())
        # 重绑请求通知运行中的进程重新核对采集配置并释放或重新打开句柄。
        code, reply = lab.api_response("action", request)
        detail["paused_http"], detail["paused"] = code, reply
        require(code == 202 and reply.get("ok") is False and reply["status"] == "pending_sync"
                and reply["steps"]["binding"] == "pending" and "已禁用" in reply["detail"],
                f"暂停时未准确返回待同步状态 {reply}")
        detail["off"] = wait_for(True)
        for _ in range(5):
            lab.get_tls()
        lab.reachable()
        detail["forwarding_https_200"] = 5
    finally:
        change(original)
    code, reply = lab.api_response("action", request)
    detail["resumed_http"], detail["resumed"] = code, reply
    require(code == 200 and reply.get("ok") is True and reply.get("status") == "verified"
            and reply["steps"]["binding"] == "verified", "重启采集后未核实绑定")
    detail["on"] = wait_for(False)
    detail["after_rebind"] = wait_for(False, detail["on"]["events"])
    detail["same_process"] = lab.worker_pid() == pid
    require(detail["same_process"], "重绑后原采集进程已变化")
    write("rebind.json", detail)
    return detail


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
    busy = Path("run/tc_action.lock")
    timeline = []
    since = time.monotonic()

    def observe(event):
        row = {"step": event, "time_s": round(time.monotonic() - since, 4),
               "locked": busy.exists(), "v6_locked": Path("run/v6_sync.lock").exists()}
        if row["locked"]:
            try:
                fields = (busy / "owner").read_text().split()
                if len(fields) == 3 and fields[0].isdigit() and re.fullmatch(r"[a-zA-Z0-9_-]+", fields[1]):
                    pid = int(fields[0])
                    row.update(pid=pid, operation=fields[1], alive=Path("/proc", fields[0]).is_dir(),
                               service=next((k for k, p in lab.services.items() if p.pid == pid), "helper"))
            except OSError:
                pass
        timeline.append(row)
        write("stop.json", timeline)

    observe("before_clear")
    result = lab.action("rule_clear", mac=lab.mac)
    require(result["status"] == "applied", "规则撤销不完整")
    for iface in ("wlan2", "ifb0"):
        rows = call("tc", "class", "show", "dev", iface)
        require(set(re.findall(r"^class htb 1:(\w+)", rows, re.M)) == {"1", "9999"},
                "存在残留设备队列")
    # 控制接口读回后，等待已排队的同步写结束。不能删除或伪造锁。
    observe("after_clear")
    deadline = time.monotonic() + 5
    while busy.exists() and time.monotonic() < deadline:
        time.sleep(.05)
    require(not busy.exists(), "规则撤销后控制锁仍被持有")
    lab.stop(observe)
    for index in range(2):
        observe("before_cleanup_" + str(index + 1))
        require(not busy.exists(), "写者停止后控制锁未释放")
        require(not Path("run/v6_sync.lock").exists(), "写者停止后 IPv6 同步锁未释放")
        script("tc_manager", "cleanup", "wlan2")
        script("iptables_manager", "cleanup", "wlan2")
        require("ifb0" not in os.listdir("/sys/class/net") and not
                call("tc", "class", "show", "dev", "wlan2"), "残留整形对象")
        for command in ("iptables-save", "ip6tables-save"):
            require("HNC" not in call(command), "残留 HNC 规则")
        lab.reachable()
    observe("clean")
    require(not busy.exists() and not Path("run/v6_sync.lock").exists(), "清理后锁未释放")
    require(during["lost"] == 0, "进程恢复期间转发丢包")
    return {"terminated": "hnc_dpid", "signal": "SIGKILL", "supervisor": "hnc_launcher",
            "observed_new_pid_s": round(restart, 3), "observed_fresh_capture_s": round(captured, 3),
            "during_restart": during, "preserved_rule": True, "cleanup_passes": 2,
            "ipv4_ipv6_reachable": True}


def drain(lab):
    """等真实撤限后的 IPv6 同步持锁，再要求同一沙盒的 HTTP 服务正常关闭。"""
    lock = Path("run/tc_action.lock")
    httpd = lab.services["hnc_httpd"]
    lab.check()
    # 第一次设限所触发的后台同步可能还在运行。
    deadline = time.monotonic() + 4
    while lock.exists() and time.monotonic() < deadline:
        time.sleep(.01)
    require(not lock.exists(), "设限后控制锁未释放")
    result = lab.action("rule_clear", mac=lab.mac)
    require(result["status"] == "applied", "撤限未生效")
    end = time.monotonic() + 3
    while time.monotonic() < end:
        try:
            owner = (lock / "owner").read_text()
            match = re.fullmatch(r"([1-9][0-9]*) v6_sync [0-9]+\s*", owner)
            if match:
                helper = Path("/proc", match[1])
                child = re.search(rf"^PPid:\s+{httpd.pid}$", (helper / "status").read_text(), re.M)
                args = (helper / "cmdline").read_bytes().split(b"\0")
                if (child and len(args) > 2 and args[1].endswith(b"/bin/v6_sync.sh") and
                        args[2] == b"sync_macs" and owner == (lock / "owner").read_text()):
                    break
        except FileNotFoundError:
            pass
        time.sleep(.002)
    else:
        raise RuntimeError("未观测到本次 HTTP 服务的 IPv6 同步持锁")
    start = time.monotonic()
    httpd.terminate()
    rc = httpd.wait(timeout=10)
    row = {"service": "hnc_httpd", "command": "v6_sync", "owned_at_shutdown": True,
           "exit_code": rc, "seconds": round(time.monotonic() - start, 4),
           "tc_lock_released": not lock.exists(),
           "v6_lock_released": not Path("run/v6_sync.lock").exists(),
           "helper_reaped": not helper.exists()}
    write("drain.json", row)
    require(rc == 0 and row["tc_lock_released"] and row["v6_lock_released"] and row["helper_reaped"],
            f"退出时同步未正常收尾 {row}")
    lab.reachable()
    return row
