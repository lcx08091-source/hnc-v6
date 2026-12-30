"""从两份接收端原始输出和两端队列样本复算，并独立验证各组达到预期。"""
import json
from pathlib import Path
import re
import sys

A = {4: "192.168.43.5", 6: "2001:db8:1::5"}
B = {4: "192.168.43.6", 6: "2001:db8:1::6"}
SERVER = {4: "198.51.100.2", 6: "2001:db8:2::2"}


def read(root, name):
    return json.loads((root / (name+".json")).read_text())


def check(value, why):
    if not value:
        raise ValueError(why)


def assess(root, phase, family, direction, timing, before, after):
    name = f"{phase}-v{family}-{direction}"
    limited = phase != "reset"
    expected = 10 if limited else 40
    errors = []
    receivers = []
    check(0 <= timing["launch_ms"] <= 250 and 11.5 <= timing["wall_s"] <= 20, name+" 启动同步")
    for i, client in enumerate([A, B]):
        src, dst = ((client[family], SERVER[family]) if direction == "up" else
                    (SERVER[family], client[family]))
        for side, local, remote in (("tx", src, dst), ("rx", dst, src)):
            report = read(root, f"{name}-{i}-{side}")
            test = report["start"]["test_start"]
            peers = report["start"]["connected"]
            check("error" not in report and test["duration"] == 12 and
                  test["protocol"] == "TCP" and test["num_streams"] == len(peers) == 2 and
                  all(p["local_host"] == local and p["remote_host"] == remote for p in peers),
                  f"{name}-{i}-{side} 地址、流数或用时错误")
        samples = [part["sum"] for part in report["intervals"][2:12]]
        check(len(samples) == 10 and abs(samples[0]["start"]-2)<.25 and abs(samples[-1]["end"]-12)<.5
              and all(.5 < s["seconds"] < 1.5 and not s["sender"] and not s["omitted"] for s in samples),
              name+" 接收端采样范围")
        elapsed = sum(s["seconds"] for s in samples)
        size = sum(s["bytes"] for s in samples)
        mbps = round(size*8/elapsed/1e6, 4)
        flowing = sum(s["bytes"]>0 for s in samples)
        if flowing < 9:
            errors.append(f"设备 {i+1} 仅 {flowing}/10 个稳态秒有接收")
        if not limited and abs(mbps/20-1) > .15:
            errors.append(f"设备 {i+1} 未恢复至 20 Mbps 容差范围")
        receivers.append(dict(mbps=mbps, bytes=size, seconds=round(elapsed,6), flowing_intervals=flowing))
    total = round(sum(r["mbps"] for r in receivers), 4)
    error = round((total/expected-1)*100,3)
    if abs(error) > 15:
        errors.append(f"合计偏差 {error:g}%")
    dev = "wlan2" if direction == "down" else "ifb0"
    for snapshot in (before, after):
        root_speed = "10Mbit" if limited else "1Gbit"
        check("rate "+root_speed+" ceil "+root_speed+" " in snapshot[dev]["1:1"]["class_info"],
              name+" 根队列读回不符")
    counted = {cid: row["bytes"]-before[dev][cid]["bytes"] for cid, row in after[dev].items()
               if cid in before[dev] and row["class_info"].startswith("parent 1:1 ")}
    regular = [cid for cid,n in counted.items() if cid!="1:9999" and n>0]
    if len(regular) != (1 if phase == "default" else 2):
        errors.append("有流量的设备队列数不符")
    if phase == "default" and counted.get("1:9999",0)<=0:
        errors.append("默认队列无流量")
    if not limited:
        for cid in regular:
            if any(not re.search(r"\bceil 20Mbit\b", snap[dev][cid]["class_info"])
                   for snap in (before,after)):
                errors.append("关闭全局后设备上限读回不符")
    return dict(name=name, target_mbps=expected, total_mbps=total, error_pct=error, receivers=receivers,
                queue_delta_bytes=counted, errors=errors)


def verify(root):
    import hashlib
    report = read(root, 'sla_result')
    info = read(root, 'info')
    check(info == report['environment'] and info['private_netns'] == 4, "网络空间")
    check(info['discovery'] == "watchdog" and info['dpi']['tls_events_at_start'] > 0 and
          info['dpi']['module_version'] == info['module']['version'] and
          set(info['programs']) == {'hnc_httpd', 'hnc_watchdog', 'hnc_dpid', 'hnc_launcher', 'hotspotd'},
          "真实进程")
    digest = hashlib.sha256()
    rows = [line.split("  ") for line in (root / 'native.sha256').read_text().splitlines()]
    for hexdigest, filename in sorted(rows, key=lambda pair:pair[1]):
        digest.update(filename.encode() + b'\x00' + bytes.fromhex(hexdigest))
    check(info['native_sha256'] == digest.hexdigest(), "可执行文件摘要")
    neighbors = {peer['dst']:peer.get('lladdr') for peer in read(root, 'neighbors')}
    macs = info['client_macs']
    check(len(set(macs)) == len(macs) == 2 and
          all(neighbors.get(client[ip]) == macs[k] for k,client in enumerate([A,B]) for ip in (4,6)),
          "双栈邻居与 MAC 不符")
    actions = [json.loads(row) for row in (root/'actions.jsonl').read_text().splitlines()]
    check(len(actions) == 4 and all(row['result']['ok'] for row in actions), "规则回执")
    for k, mac in enumerate(macs):
        dev, agg = actions[k*2:k*2+2]
        check(dev['action'] == 'rule_set' and dev['params'] == {
            'mac':mac, 'rate_down':'20mbit', 'rate_up':'20mbit'} and
            dev['result']['status'] == 'applied' and dev['result']['steps']['readback'] == 'verified',
            "设备未核验")
        want = (dict(enabled='true', autorate_enabled='false', rate_up='10mbit', rate_down='10mbit')
                if not k else dict(enabled='false'))
        check(agg['action'] == 'global_shaper_set' and agg['params'] == want and
              agg['result']['status'] == 'verified', "全局未核验")
    families = {'aggregate621-4':[4], 'aggregate621-6':[6], 'aggregate621-dual':[4,6]}[report['suite']]

    check(info["requested_path"] in ("auto", "shell") and
          info["native_dp_disabled"] == (info["requested_path"] == "shell"), "执行路径开关不一致")
    for phase, target in (("enable", 10000), ("disable", 0)):
        tier = read(root, "shaper-" + phase)
        backend = tier["shaper_backend"]
        check(tier["shaper_status"] == "applied" and
              tier["global_down_kbps"] == tier["global_up_kbps"] == target and
              backend in ("netlink_htb", "tc_batch", "tc_shell") and
              (not info["native_dp_disabled"] or backend == "tc_shell"), "执行路径或目标有误")
        print(phase, backend, target, "kbps")

    def snapshot(prefix):
        result = {}
        for iface in ('wlan2', 'ifb0'):
            lines = (root / (prefix + '-' + iface + '.txt')).read_text().splitlines()
            result[iface] = {}
            for idx, line in enumerate(lines):
                if line.startswith('class htb '):
                    _, _, handle, details = line.split(' ',3)
                    sent = lines[idx+1].split()
                    check(sent[0] == 'Sent' and sent[2] == 'bytes' and handle not in result[iface],
                          "队列统计")
                    result[iface][handle] = dict(bytes=int(sent[1]), class_info=details)
            check({'1:1','1:9999'} <= set(result[iface]), "根与默认队列")
        return result

    observed = []
    for phase in ('default','both','reset'):
        for family in families:
            for direction in ('down','up'):
                name = f"{phase}-v{family}-{direction}"
                for k in range(2):
                    tx = read(root, name+f"-{k}-tx")
                    rx = read(root, name+f"-{k}-rx")
                    test = tx['start']['test_start']
                    check(test['reverse'] == 0 and test['target_bitrate'] == 15_000_000 and
                          test['blksize'] == 4096 and not test['omit'], name+' 发送参数')
                    send = tx['start']['connected']
                    receive = rx['start']['connected']
                    check(sorted((p['local_port'],p['remote_port']) for p in send) ==
                          sorted((p['remote_port'],5201+k) for p in receive) and
                          all(p['local_port'] == 5201+k for p in receive), name+' 双端连接')
                row = assess(root, phase, family, direction, read(root, name+'-timing'),
                             snapshot(name+'-start'), snapshot(name+'-end'))
                observed.append(row)
                print(name, [r['mbps'] for r in row['receivers']], row['total_mbps'], row['errors'])
    check(report['measurements'] == observed, "实测与报告不一致")
    valid = not any(r['errors'] for r in observed)
    check(report['completed'] == valid, "完成标记与实测不符")
    print("样本复算一致，" + ("全部通过" if valid else "存在未通过项目"))
    return valid


if __name__ == '__main__':
    sys.exit(0 if verify(Path(sys.argv[1])) else 1)
