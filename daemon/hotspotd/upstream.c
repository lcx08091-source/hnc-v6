/* upstream.c — HNC v5.0 上游 ifindex 探测实现
 *
 * alpha.2: Tier 1 (ip route) + Tier 2 (/proc/net/route)
 * alpha.4 P0-C: + Tier 3 BPF upstream4_map 反查, 且 Tier 3 优先
 *
 * SPDX-License-Identifier: GPL-2.0
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "upstream.h"
#include "runtime_files.h"
#include "hnc_helpers.h"   /* v5.9.0: hnc_run_cmd_timeout (Tier1 超时执行) */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <linux/bpf.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include <net/if.h>
#include <pthread.h>

#ifndef __NR_bpf
#  if defined(__aarch64__)
#    define __NR_bpf 280
#  elif defined(__arm__)
#    define __NR_bpf 386
#  elif defined(__x86_64__)
#    define __NR_bpf 321
#  elif defined(__i386__)
#    define __NR_bpf 357
#  else
#    error "unknown arch, define __NR_bpf"
#  endif
#endif

/* BUG-004: 缓存已知热点接口名,防止上游探测把它误判为 upstream。
 * 由 upstream_detect_primary() 在每次探测前从状态文件刷新。
 * 空字符串表示尚未确认(早期启动)。 */
static char g_known_hs_iface[IFNAMSIZ] = {0};
static pthread_mutex_t g_hs_iface_lock = PTHREAD_MUTEX_INITIALIZER;

static void get_known_hs_iface(char out[IFNAMSIZ])
{
    pthread_mutex_lock(&g_hs_iface_lock);
    memcpy(out, g_known_hs_iface, IFNAMSIZ);
    out[IFNAMSIZ - 1] = '\0';
    pthread_mutex_unlock(&g_hs_iface_lock);
}

static void refresh_known_hs_iface(void)
{
    char buf[IFNAMSIZ] = {0};
    FILE *f;
    char line[256];

    /* Tier 1: hnc_state — ACTIVE:<iface> */
    f = fopen("/data/local/hnc/run/hnc_state", "re");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "ACTIVE:", 7) == 0) {
                char *nl = strpbrk(line + 7, "\r\n \t");
                if (nl) *nl = '\0';
                if (line[7] != '\0') {
                    snprintf(buf, sizeof(buf), "%.*s", (int)sizeof(buf) - 1, line + 7);
                    fclose(f);
                    goto done;
                }
            }
        }
        fclose(f);
    }

    /* Tier 2: hotspot_iface file */
    f = fopen("/data/local/hnc/run/hotspot_iface", "re");
    if (f) {
        if (fgets(line, sizeof(line), f)) {
            char *nl = strpbrk(line, "\r\n \t");
            if (nl) *nl = '\0';
            if (line[0] != '\0') {
                snprintf(buf, sizeof(buf), "%.*s", (int)sizeof(buf) - 1, line);
            }
        }
        fclose(f);
    }

done:
    if (buf[0] != '\0') {
        pthread_mutex_lock(&g_hs_iface_lock);
        snprintf(g_known_hs_iface, sizeof(g_known_hs_iface), "%s", buf);
        pthread_mutex_unlock(&g_hs_iface_lock);
    }
}

struct downstreams {
    struct stat file;
    size_t count;
    char names[64][IFNAMSIZ];
};

/* hnc_iface.sh 原子发布的 schema 1。接口名不含转义。候选、默认路由与
 * 上游字段也可能含有同名接口，只采纳明确列出的下游。 */
static int parse_downstreams(const char *json, struct downstreams *set)
{
    static const char *const fields[] = {
        "\"iface\"", "\"tethered\"", "\"local_only\"", "\"wifi_tether\"",
        "\"eth_tether\"", "\"usb_tether\"", "\"bt_tether\""
    };
    const char *space = " \t\r\n";
    const char *end = json + strlen(json);
    while (end > json && isspace((unsigned char)end[-1])) --end;
    if (end == json || end[-1] != '}' || json[strspn(json, space)] != '{') return 0;
    for (size_t i = 0; i < sizeof(fields)/sizeof(*fields); ++i) {
        const char *p = strstr(json, fields[i]);
        if (!p) {
            if (i < 3) return 0;
            continue;
        }
        p += strlen(fields[i]);
        p += strspn(p, space);
        if (*p++ != ':') return 0;
        p += strspn(p, space);
        if (i && *p++ != '[') return 0;
        p += strspn(p, space);
        if (i && *p == ']') continue;
        for (;;) {
            if (*p++ != '"') return 0;
            size_t len = strcspn(p, "\"\\");
            if (p[len] != '"' || len >= IFNAMSIZ || (i && !len)) return 0;
            if (len) {
                if (set->count == sizeof(set->names)/sizeof(*set->names)) return 0;
                memcpy(set->names[set->count++], p, len);
            }
            if (!i) break;
            p += len + 1;
            p += strspn(p, space);
            if (*p == ']') break;
            if (*p++ != ',') return 0;
            p += strspn(p, space);
        }
    }
    return 1;
}

/* 这份名单只排除下游，不凭时间推断角色互换。每次写前复核文件代次，
 * 扫描同一批配额时只解析一次。探测文件损坏时暂缓双角色接口。 */
static int report_allows_uplink(const char *name)
{
    static struct downstreams cached;
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/run/iface_detect.json", runtime_root());
    int allowed = strcmp(name, "wlan0") && strncmp(name, "eth", 3);
    if (n <= 0 || (size_t)n >= sizeof(path)) return allowed;

    pthread_mutex_lock(&g_hs_iface_lock);
    struct stat st;
    if (lstat(path, &st)) {
        if (errno == ENOENT) allowed = 1;
    } else if (same_file(&st, &cached.file)) {
        allowed = 1;
    } else if (S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 65536) {
        struct downstreams next = {.file = st};
        size_t cap = (size_t)st.st_size + 1;
        char *json = malloc(cap);
        if (json && control_text(path, json, cap) && parse_downstreams(json, &next) &&
            !lstat(path, &st) && same_file(&st, &next.file)) {
            cached = next;
            allowed = 1;
        }
        free(json);
    }
    for (size_t i = 0; i < cached.count; ++i) {
        if (!strcmp(cached.names[i], name)) {
            allowed = 0;
            break;
        }
    }
    pthread_mutex_unlock(&g_hs_iface_lock);
    return allowed;
}

/* 与 ./bin/hnc_iface.sh 的蜂窝、以太口及 Wi-Fi STA 分类保持一致。
 * 所有来源使用同一许可表，隧道、聚合口、CLAT 和 USB 等下游不能据此拿到配额。 */
static int physical_upstream(const char *name, const char *hs_iface)
{
    if (!name || !*name || (hs_iface && !strcmp(name, hs_iface))) return 0;
    if (!strcmp(name, "wlan0")) return report_allows_uplink(name);
    static const char *const prefixes[] = {
        "rmnet_data", "rmnet", "ccmni", "sipa_eth", "gti", "wwan", "eth", "seth_"
    };
    for (size_t i = 0; i < sizeof(prefixes)/sizeof(*prefixes); i++) {
        size_t len = strlen(prefixes[i]);
        if (strncmp(name, prefixes[i], len)) continue;
        const char *suffix = name + len;
        if (!strcmp(prefixes[i], "seth_")) {
            size_t n = strspn(suffix, "abcdefghijklmnopqrstuvwxyz");
            if (!n) return 0;
            suffix += n;
        }
        return *suffix && !suffix[strspn(suffix, "0123456789")] && report_allows_uplink(name);
    }
    return 0;
}

static int looks_like_uplink_iface(const char *name)
{
    char hs_iface[IFNAMSIZ];
    get_known_hs_iface(hs_iface);
    return physical_upstream(name, hs_iface);
}

int upstream_is_current(int idx, const char *expected)
{
    char name[IFNAMSIZ];
    if (idx <= 0 || !if_indextoname((unsigned)idx, name) ||
        (expected && strcmp(name, expected))) return 0;
    if (!strcmp(name, "wlan0") || !strncmp(name, "eth", 3)) refresh_known_hs_iface();
    return looks_like_uplink_iface(name) && if_nametoindex(name) == (unsigned)idx;
}

/* ══════════════════════════════════════════════════════════
 * Tier 1: 纯 C AF_NETLINK RTM_GETROUTE -> 无发包 UDP connect+getsockname
 *         -> 失败时回退 /system/bin/ip route get 8.8.8.8
 * ══════════════════════════════════════════════════════════ */

static int detect_via_netlink_getroute(const char *hs_iface,
                                       int *ifindex_out,
                                       char *ifname_out,
                                       size_t ifname_size,
                                       int *saw_excluded_out)
{
    if (saw_excluded_out) *saw_excluded_out = 0;

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) return -1;

    struct timeval tv = { .tv_sec = 0, .tv_usec = 200000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_nl local_nl;
    memset(&local_nl, 0, sizeof(local_nl));
    local_nl.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&local_nl, sizeof(local_nl)) < 0) {
        close(fd);
        return -1;
    }

    struct {
        struct nlmsghdr nlh;
        struct rtmsg    rtm;
        uint8_t         attr_buf[64];
    } __attribute__((aligned(8))) req;
    _Static_assert(__builtin_offsetof(__typeof__(req), attr_buf) == NLMSG_LENGTH(sizeof(struct rtmsg)),
                   "getroute req attr_buf offset mismatch");

    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len   = NLMSG_LENGTH(sizeof(struct rtmsg));
    req.nlh.nlmsg_type  = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST;
    req.nlh.nlmsg_seq   = 1U;

    req.rtm.rtm_family  = AF_INET;
    req.rtm.rtm_dst_len = 32;

    uint32_t dst_ip = htonl(0x08080808U); /* 8.8.8.8 */
    struct rtattr dst_rta = {
        .rta_len  = (unsigned short)RTA_LENGTH(sizeof(dst_ip)),
        .rta_type = RTA_DST,
    };
    memcpy(req.attr_buf, &dst_rta, sizeof(dst_rta));
    memcpy(req.attr_buf + RTA_LENGTH(0), &dst_ip, sizeof(dst_ip));
    req.nlh.nlmsg_len = (uint32_t)(NLMSG_ALIGN(req.nlh.nlmsg_len) + RTA_ALIGN(dst_rta.rta_len));

    struct sockaddr_nl kern_nl;
    memset(&kern_nl, 0, sizeof(kern_nl));
    kern_nl.nl_family = AF_NETLINK;

    ssize_t sent;
    do {
        sent = sendto(fd, &req, req.nlh.nlmsg_len, MSG_NOSIGNAL,
                      (struct sockaddr *)&kern_nl, sizeof(kern_nl));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        close(fd);
        return -1;
    }

    _Alignas(8) uint8_t resp_buf[4096];
    ssize_t n;
    do {
        n = recv(fd, resp_buf, sizeof(resp_buf), 0);
    } while (n < 0 && errno == EINTR);
    close(fd);
    if (n <= 0) return -1;

    size_t rem = (size_t)n;
    for (size_t off = 0; rem >= sizeof(struct nlmsghdr); ) {
        struct nlmsghdr h;
        memcpy(&h, resp_buf + off, sizeof(h));
        if (h.nlmsg_len < sizeof(struct nlmsghdr) || (size_t)h.nlmsg_len > rem)
            break;
        size_t step = NLMSG_ALIGN(h.nlmsg_len);
        if (step > rem) step = rem;

        if (h.nlmsg_type == NLMSG_ERROR)
            return -1;

        if (h.nlmsg_type == RTM_NEWROUTE &&
            h.nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
            size_t attr_off = NLMSG_SPACE(sizeof(struct rtmsg));
            if ((size_t)h.nlmsg_len > attr_off) {
                size_t attr_rem = (size_t)h.nlmsg_len - attr_off;
                const uint8_t *ap = resp_buf + off + attr_off;
                while (attr_rem >= sizeof(struct rtattr)) {
                    struct rtattr a;
                    memcpy(&a, ap, sizeof(a));
                    if (a.rta_len < sizeof(struct rtattr) || (size_t)a.rta_len > attr_rem)
                        break;
                    if (a.rta_type == RTA_OIF &&
                        (size_t)a.rta_len >= RTA_LENGTH(sizeof(uint32_t))) {
                        uint32_t oif = 0;
                        memcpy(&oif, ap + RTA_LENGTH(0), sizeof(oif));
                        if (oif > 0U && oif <= 65535U) {
                            char iface[IFNAMSIZ] = {0};
                            if (if_indextoname(oif, iface) != NULL) {
                                if (!physical_upstream(iface, hs_iface)) {
                                    fprintf(stderr, "[upstream] Tier1(nl): skipping iface '%s'\n", iface);
                                    if (saw_excluded_out) *saw_excluded_out = 1;
                                    return -1;
                                }
                                *ifindex_out = (int)oif;
                                snprintf(ifname_out, ifname_size, "%s", iface);
                                return 0;
                            }
                        }
                    }
                    size_t astep = RTA_ALIGN(a.rta_len);
                    if (astep > attr_rem) break;
                    ap += astep;
                    attr_rem -= astep;
                }
            }
        }
        off += step;
        rem -= step;
    }
    return -1;
}

static int detect_via_udp_connect(const char *hs_iface,
                                  int *ifindex_out,
                                  char *ifname_out,
                                  size_t ifname_size,
                                  int *saw_excluded_out)
{
    if (saw_excluded_out) *saw_excluded_out = 0;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(53);
    dst.sin_addr.s_addr = htonl(0x08080808U); /* 8.8.8.8 — UDP connect 零发包 */

    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(fd);
        return -1;
    }

    struct sockaddr_in local_sa;
    memset(&local_sa, 0, sizeof(local_sa));
    socklen_t slen = (socklen_t)sizeof(local_sa);
    if (getsockname(fd, (struct sockaddr *)&local_sa, &slen) != 0 ||
        local_sa.sin_family != AF_INET ||
        local_sa.sin_addr.s_addr == 0U ||
        (ntohl(local_sa.sin_addr.s_addr) >> 24) == 127U) {
        close(fd);
        return -1;
    }

    struct ifreq ifr_buf[64];
    memset(ifr_buf, 0, sizeof(ifr_buf));
    struct ifconf ifc;
    memset(&ifc, 0, sizeof(ifc));
    ifc.ifc_len = (int)sizeof(ifr_buf);
    ifc.ifc_req = ifr_buf;

    if (ioctl(fd, SIOCGIFCONF, &ifc) != 0 || ifc.ifc_len <= 0) {
        close(fd);
        return -1;
    }
    close(fd);

    size_t n_ifr = (size_t)ifc.ifc_len / sizeof(struct ifreq);
    for (size_t i = 0; i < n_ifr; i++) {
        if (ifr_buf[i].ifr_addr.sa_family != AF_INET)
            continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)&ifr_buf[i].ifr_addr;
        if (sa->sin_addr.s_addr != local_sa.sin_addr.s_addr)
            continue;

        char iface[IFNAMSIZ];
        snprintf(iface, sizeof(iface), "%.*s", IFNAMSIZ - 1, ifr_buf[i].ifr_name);
        if (!physical_upstream(iface, hs_iface)) {
            fprintf(stderr, "[upstream] Tier1(udp): skipping iface '%s'\n", iface);
            if (saw_excluded_out) *saw_excluded_out = 1;
            return -1;
        }
        unsigned int idx = if_nametoindex(iface);
        if (idx == 0U)
            continue;
        *ifindex_out = (int)idx;
        snprintf(ifname_out, ifname_size, "%s", iface);
        return 0;
    }
    return -1;
}

int upstream_detect_via_ip_route(int *ifindex_out,
                                  char *ifname_out,
                                  size_t ifname_size)
{
    if (!ifindex_out || !ifname_out || ifname_size < 2) return -1;

    char hs_iface[IFNAMSIZ];
    get_known_hs_iface(hs_iface);

    int saw_excluded = 0;
    if (detect_via_netlink_getroute(hs_iface, ifindex_out, ifname_out,
                                    ifname_size, &saw_excluded) == 0) {
        return 0;
    }
    if (saw_excluded) return -1;

    if (detect_via_udp_connect(hs_iface, ifindex_out, ifname_out,
                               ifname_size, &saw_excluded) == 0) {
        return 0;
    }
    if (saw_excluded) return -1;

    /* 仅当纯 C Netlink 与无发包 UDP 均失败时, 回退 /system/bin/ip */
    char out[4096];
    char *const cmd[] = { "/system/bin/ip", "route", "get", "8.8.8.8", NULL };
    int n = hnc_run_cmd_timeout(cmd, out, sizeof(out), 500);
    if (n <= 0) return -1;

    int found = 0;
    char *save = NULL;
    for (char *line = strtok_r(out, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        const char *dev = strstr(line, " dev ");
        if (!dev) continue;
        dev += 5;

        char iface[IFNAMSIZ] = {0};
        int i = 0;
        while (dev[i] && !isspace((unsigned char)dev[i]) && i < (int)sizeof(iface) - 1) {
            iface[i] = dev[i];
            i++;
        }
        if (i == 0 || (dev[i] && !isspace((unsigned char)dev[i]))) continue;

        if (!physical_upstream(iface, hs_iface)) {
            fprintf(stderr, "[upstream] Tier1(ip): skipping iface '%s'\n", iface);
            continue;
        }

        unsigned int idx = if_nametoindex(iface);
        if (idx == 0) continue;

        *ifindex_out = (int)idx;
        snprintf(ifname_out, ifname_size, "%s", iface);
        found = 1;
        break;
    }
    return found ? 0 : -1;
}

/* ══════════════════════════════════════════════════════════
 * Tier 2: /proc/net/route 唯一最低 metric 默认路由兜底
 * ══════════════════════════════════════════════════════════ */

static int upstream_detect_via_proc_route_file(FILE *f, int *ifindex_out,
                                                char *ifname_out, size_t ifname_size)
{
    if (!f || !ifindex_out || !ifname_out || ifname_size < 2) return -1;

    char line[512];
    if (fgets(line, sizeof(line), f) == NULL) return -1;

    unsigned int best_metric = 0;
    unsigned int best_idx = 0;
    char best_iface[IFNAMSIZ] = {0};
    int ambiguous = 0;
    while (fgets(line, sizeof(line), f)) {
        char iface[IFNAMSIZ];
        unsigned int dest, mask, flags, metric;
        if (sscanf(line, "%15s %8x %*s %x %*u %*u %u %8x",
                   iface, &dest, &flags, &metric, &mask) != 5)
            continue;
        if (dest != 0U || mask != 0U || !(flags & 0x1U) ||
            !looks_like_uplink_iface(iface))
            continue;

        unsigned int idx = if_nametoindex(iface);
        if (idx == 0) continue;
        if (best_idx == 0 || metric < best_metric) {
            best_idx = idx;
            best_metric = metric;
            snprintf(best_iface, sizeof(best_iface), "%s", iface);
            ambiguous = 0;
        } else if (metric == best_metric && idx != best_idx) {
            ambiguous = 1;
        }
    }
    if (best_idx == 0 || ambiguous) return -1;
    *ifindex_out = (int)best_idx;
    snprintf(ifname_out, ifname_size, "%s", best_iface);
    return 0;
}

int upstream_detect_via_proc_route(int *ifindex_out,
                                    char *ifname_out,
                                    size_t ifname_size)
{
    if (!ifindex_out || !ifname_out || ifname_size < 2) return -1;

    FILE *f = fopen("/proc/net/route", "re");
    if (!f) return -1;
    int rc = upstream_detect_via_proc_route_file(f, ifindex_out, ifname_out, ifname_size);
    fclose(f);
    return rc;
}

/* 共享流的 oif 比配额键更能反映当前出口。两张表都可能同时出现多个上游，
 * 表中顺序没有优先级，HNC 之前归零的配额也不能证明仍有活动流。 */
#define BPF_UPSTREAM4_MAP  "/sys/fs/bpf/tethering/map_offload_tether_upstream4_map"

#ifndef BPF_F_RDONLY
#define BPF_F_RDONLY (1U << 3)
#endif

static long _sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
    return syscall(__NR_bpf, cmd, attr, size);
}

static long open_bpf_map_rdonly_prefer(const char *pathname)
{
    union bpf_attr oattr;
    memset(&oattr, 0, sizeof(oattr));
    oattr.pathname   = (uint64_t)(uintptr_t)pathname;
    oattr.file_flags = BPF_F_RDONLY;
    long fd = _sys_bpf(BPF_OBJ_GET, &oattr, sizeof(oattr));
    if (fd >= 0)
        return fd;
    memset(&oattr, 0, sizeof(oattr));
    oattr.pathname = (uint64_t)(uintptr_t)pathname;
    return _sys_bpf(BPF_OBJ_GET, &oattr, sizeof(oattr));
}

#define BPF_LIMIT_MAP_PATH "/sys/fs/bpf/tethering/map_offload_tether_limit_map"
#define UPLINK_CANDIDATES 16
#define UPLINK_SCAN_MAX 128

struct uplinks {
    unsigned idx[UPLINK_CANDIDATES];
    size_t count;
    int observed;
    int incomplete;
    int zero_only;
};

static int contains_uplink(const struct uplinks *set, unsigned idx)
{
    for (size_t i = 0; i < set->count; ++i)
        if (set->idx[i] == idx) return 1;
    return 0;
}

static void read_uplinks(int flow, struct uplinks *set)
{
    int fd = (int)open_bpf_map_rdonly_prefer(flow ? BPF_UPSTREAM4_MAP : BPF_LIMIT_MAP_PATH);
    if (fd < 0) return;
    unsigned char key[128] = {0}, next[128] = {0}, value[128] = {0};
    struct bpf_map_info info = {0};
    union bpf_attr attr = {0};
    attr.info.bpf_fd = (uint32_t)fd;
    attr.info.info_len = sizeof(info);
    attr.info.info = (uint64_t)(uintptr_t)&info;
    if (_sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0 ||
        (info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH) ||
        !info.key_size || info.key_size > sizeof(key) ||
        info.value_size < sizeof(uint32_t) || info.value_size > sizeof(value) ||
        (!flow && (info.key_size != sizeof(uint32_t) || info.value_size != sizeof(uint64_t)))) {
        close(fd);
        return;
    }
    /* 遍历限长，表变化造成的循环或读取中断不能被误认成唯一出口。
     * 首键兼容只支持全零种子或 NULL 的不同内核。 */
    set->incomplete = 1;
    for (unsigned i = 0; i <= UPLINK_SCAN_MAX; ++i) {
        union bpf_attr step = {0};
        step.map_fd = (uint32_t)fd;
        step.key = (uint64_t)(uintptr_t)key;
        step.next_key = (uint64_t)(uintptr_t)next;
        long rc = _sys_bpf(BPF_MAP_GET_NEXT_KEY, &step, sizeof(step));
        if (rc < 0 && !i && errno == ENOENT) {
            step.key = 0;
            rc = _sys_bpf(BPF_MAP_GET_NEXT_KEY, &step, sizeof(step));
        }
        if (rc < 0) {
            set->incomplete = errno != ENOENT;
            break;
        }
        if (i == UPLINK_SCAN_MAX || (i && !memcmp(key, next, info.key_size))) break;
        memcpy(key, next, info.key_size);
        union bpf_attr lookup = {0};
        lookup.map_fd = (uint32_t)fd;
        lookup.key = (uint64_t)(uintptr_t)key;
        lookup.value = (uint64_t)(uintptr_t)value;
        if (_sys_bpf(BPF_MAP_LOOKUP_ELEM, &lookup, sizeof(lookup)) < 0) break;
        uint32_t idx;
        memcpy(&idx, flow ? value : key, sizeof(idx));
        if (!idx || idx > INT32_MAX) continue;
        set->observed = 1;
        if (contains_uplink(set, idx) || !upstream_is_current((int)idx, NULL)) continue;
        if (set->count == UPLINK_CANDIDATES) break;
        set->idx[set->count++] = idx;
        if (!flow && set->count == 1) {
            uint64_t quota;
            memcpy(&quota, value, sizeof(quota));
            set->zero_only = quota == 0;
        }
    }
    close(fd);
}

static int publish_uplink(unsigned idx, int *index, char *name, size_t size)
{
    char live[IFNAMSIZ];
    if (!index || !name || !if_indextoname(idx, live) ||
        strlen(live) >= size || !upstream_is_current((int)idx, live)) return -1;
    *index = (int)idx;
    snprintf(name, size, "%s", live);
    return 0;
}

static int unique_uplink(const struct uplinks *set, int *index, char *name, size_t size)
{
    if (set->count != 1 || set->incomplete || set->zero_only) return -1;
    return publish_uplink(set->idx[0], index, name, size);
}

int upstream_detect_via_bpf(int *index, char *name, size_t size)
{
    struct uplinks flows = {0};
    read_uplinks(1, &flows);
    return unique_uplink(&flows, index, name, size);
}

int upstream_detect_via_limit_map(int *index, char *name, size_t size)
{
    struct uplinks limits = {0};
    read_uplinks(0, &limits);
    return unique_uplink(&limits, index, name, size);
}

#ifndef HNC_UPSTREAM_DUMP
#define HNC_UPSTREAM_DUMP "/system/bin/dumpsys"
#endif

/* 仅在有歧义时读取当前共享段。0 表示没有读数，可再查路由。
 * 明确没有上游、多口分流和无法辨明的接口返回 -1，等待下一轮。 */
static int tether_uplink(void)
{
    if (access(HNC_UPSTREAM_DUMP, X_OK) != 0) return 0;
    char *const args[] = {HNC_UPSTREAM_DUMP, "tethering", NULL};
    const size_t cap = 65536;
    char *dump = malloc(cap);
    if (!dump) return -1;
    int n = hnc_run_cmd_timeout(args, dump, cap, 800);
    int result = 0, in_state = 0, wanted = 0;
    size_t depth = 0;
    if (n <= 0) goto done;
    if ((size_t)n >= cap - 1) { result = -1; goto done; }
    char *save = NULL;
    for (char *raw = strtok_r(dump, "\r\n", &save); raw; raw = strtok_r(NULL, "\r\n", &save)) {
        size_t left = strspn(raw, " \t");
        char *line = raw + left;
        if (!*line) continue;
        size_t end = strlen(line);
        while (end && isspace((unsigned char)line[end-1])) line[--end] = '\0';
        if (!strcasecmp(line, "Log:") || !strcasecmp(line, "Logs:") ||
            !strcasecmp(line, "Hardware offload:") || !strcasecmp(line, "History:") ||
            !strcasecmp(line, "Tethering log:") || !strcasecmp(line, "Tethering logs:")) break;
        if (!in_state) {
            if (!strcmp(line, "Tether state:")) { in_state = 1; depth = left; }
            continue;
        }
        /* 部分系统把这两个字段与标题对齐，其余同级字段仍结束当前段。 */
        if (left < depth) break;
        if (!strncmp(line, "Upstream wanted:", 16)) {
            if (wanted || strcmp(line, "Upstream wanted: true")) { result = -1; goto done; }
            wanted = 1;
            continue;
        }
        const char heading[] = "Current upstream interface(s):";
        const char single[] = "Current upstream interface:";
        int plural = !strncmp(line, heading, sizeof(heading)-1);
        if (!plural && strncmp(line, single, sizeof(single)-1)) {
            if (left == depth) break;
            continue;
        }
        if (result) { result = -1; goto done; }
        char *list = line + (plural ? sizeof(heading)-1 : sizeof(single)-1);
        list += strspn(list, " \t");
        if (plural) {
            size_t len = strlen(list);
            if (len < 3 || *list != '[' || list[len-1] != ']') { result = -1; goto done; }
            list[len-1] = '\0';
            list++;
        }
        char *tail = NULL;
        for (char *item = strtok_r(list, ", \t", &tail); item; item = strtok_r(NULL, ", \t", &tail)) {
            if (!strncmp(item, "v4-", 3)) item += 3;
            unsigned idx = looks_like_uplink_iface(item) ? if_nametoindex(item) : 0;
            if (!idx || idx > INT32_MAX || (result && result != (int)idx)) { result = -1; goto done; }
            result = (int)idx;
        }
        if (!result) { result = -1; goto done; }
    }
    if (result && !wanted) result = -1;
done:
    free(dump);
    return result;
}

int upstream_detect_primary(int *index, char *name, size_t size)
{
    if (!index || !name || size < 2) return -1;
    refresh_known_hs_iface();
    struct uplinks candidates = {0};
    read_uplinks(1, &candidates);
    if (!candidates.count && !candidates.incomplete)
        read_uplinks(0, &candidates);
    if (unique_uplink(&candidates, index, name, size) == 0) return 0;

    /* 热点与本机可分走不同物理出口，当前共享状态优先。若只有本机路由，
     * 多个候选时它必须命中其中之一。仅剩被排除的旧键时也要先核对共享出口。 */
    if (candidates.observed || candidates.incomplete) {
        int shared = tether_uplink();
        if (shared < 0) return -1;
        if (shared > 0) return publish_uplink((unsigned)shared, index, name, size);
        /* 只读到部分键时，连候选范围都无法确认，不能按其顺序筛本机路由。 */
        if (candidates.incomplete) return -1;
    }
    int idx = 0;
    char route[IFNAMSIZ];
    if (upstream_detect_via_ip_route(&idx, route, sizeof(route)) != 0 &&
        upstream_detect_via_proc_route(&idx, route, sizeof(route)) != 0) return -1;
    if (candidates.count > 1 && !contains_uplink(&candidates, (unsigned)idx)) return -1;
    if (!upstream_is_current(idx, route)) return -1;
    return publish_uplink((unsigned)idx, index, name, size);
}
