/* upstream.h — 热点物理上游 ifindex 探测
 *
 * 背景:
 *   alpha.1 用 /proc/net/route 找 default route, 在 ColorOS + 5G 多上游环境下
 *   失败 — default route 不在 main table, 而在 per-iface table (rmnet_data3 等)。
 *   真机现象: `ip route show` 看 main table 无 default, 但 BPF limit_map 里
 *   ifindex=30 (rmnet_data3) 正在转发流量。
 *
 * 各层均排除已知下游、VPN 和隧道接口。探测顺序与 upstream_detect_primary 一致。
 *   Tier 3 从 BPF upstream4_map 读取转发流量的出口。
 *   Tier 4 从 BPF limit_map 反查上游接口。多候选、仅有零配额或只剩已排除的接口时，
 *          先核对当前共享出口，明确分流时等待重查，无读数再查物理路由。
 *   Tier 1 依次尝试 Netlink、UDP connect 和 ip route get。
 *   Tier 2 扫描 /proc/net/route 中处于 UP 状态的默认路由。
 *          仅当最低 metric 对应唯一候选接口时才采用该接口。
 *
 * SPDX-License-Identifier: GPL-2.0
 */

#ifndef HNC_UPSTREAM_H
#define HNC_UPSTREAM_H

#include <stddef.h>

/* 探测当前 Android 用户 (uid=0) 视角的主上游 ifindex + ifname
 *
 * 成功:
 *   返回 0, *ifindex_out > 0, ifname_out 填入 NUL-terminated iface name
 *
 * 失败:
 *   返回 -1, 两个输出参数不变。上次缓存仅供诊断，不能用于新的配额写入。
 */
int upstream_detect_primary(int *ifindex_out,
                             char *ifname_out,
                             size_t ifname_size);

/* 写入前复核接口编号、物理角色及可选的名称绑定。 */
int upstream_is_current(int idx, const char *expected);

/* 内部 tier 测试 hook, 仅单元测试用
 * 生产代码请直接调 upstream_detect_primary */
int upstream_detect_via_ip_route(int *ifindex_out,
                                  char *ifname_out,
                                  size_t ifname_size);

int upstream_detect_via_proc_route(int *ifindex_out,
                                    char *ifname_out,
                                    size_t ifname_size);

/* Tier 3 从 tethering BPF map 读取 oif (upstream ifindex) */
int upstream_detect_via_bpf(int *ifindex_out,
                             char *ifname_out,
                             size_t ifname_size);

int upstream_detect_via_limit_map(int *index, char *name, size_t size);

#endif /* HNC_UPSTREAM_H */
