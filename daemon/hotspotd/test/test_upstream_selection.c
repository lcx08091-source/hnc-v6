// 接口、路由、共享框架、流表与配额均为进程内替身。只读写测试目录。
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include "hnc_helpers.h"
#include "offload/adapter.h"

// 与 Go 及 Shell 的接口分类样例对照。下标作为模拟 ifindex。
static const struct {
    const char *name;
    int physical;
} samples[] = {
    {"-", 0}, {"ccmni0", 1}, {"ccmni1", 1}, {"ncm0", 0}, {"wlan1", 0},
    {"tailscale0", 0}, {"xfrm0", 0}, {"Meta", 0}, {"sing_tun0", 0},
    {"utun0", 0}, {"tun2", 0}, {"ppp0", 0}, {"wg3", 0}, {"tap1", 0},
    {"wlan0", 1}, {"eth0", 1}, {"v4-ccmni1", 0}, {"ip6tnl0", 0}, {"rmnet_ipa0", 0},
    {"rmnet_data3", 1}, {"rmnet2", 1}, {"seth_lte2", 1}, {"sipa_eth0", 1},
    {"gti1", 1}, {"wwan9", 1}, {"swlan0", 0}, {"wlan4", 0}, {"ipsec0", 0},
    {"bt-pan", 0}, {"r_rmnet0", 0}, {"veth0", 0}, {"seth_0", 0}, {"ccmni", 0},
    {"rmnet_data", 0}, {"eth0.1", 0}, {"clat4", 0}, {"bridge0", 0}
};
enum { COUNT = sizeof(samples) / sizeof(*samples) };
static unsigned routes, route_gets, flow, second_flow, flow_fd, seq[COUNT], length, updates;
static uint64_t values[COUNT];
static const char *shared, *dump;
static int lose_index, interrupt_scan, new_hotspot, renamed, switch_role;
#define HNC_UPSTREAM_DUMP "/bin/true"

static int changed_name(void)
{
    return renamed == 1 || (renamed == 2 && access("run/offload_quota.state", F_OK) == 0);
}

static unsigned by_name(const char *name)
{
    if (changed_name() && !strcmp(name, "rmnet0")) return 1;
    if (changed_name() && !strcmp(name, "ccmni0")) return 0;
    for (unsigned i = 1; i < COUNT; ++i)
        if (!strcmp(name, samples[i].name)) return i;
    return 0;
}

static char *by_index(unsigned i, char out[IFNAMSIZ])
{
    if (!i || i >= COUNT) return NULL;
    if (switch_role && access("run/offload_quota.state", F_OK) == 0) {
        assert(!rename("run/iface.next", "run/iface_detect.json"));
        switch_role = 0;
    }
    if (lose_index && i == 1 && access("run/offload_quota.state", F_OK) == 0)
        i = by_name("tailscale0");
    snprintf(out, IFNAMSIZ, "%s", changed_name() && i == 1 ? "rmnet0" : samples[i].name);
    return out;
}

static FILE *offline_input(const char *path, const char *mode)
{
    if (!strcmp(path, "/data/local/hnc/run/hnc_state")) {
        if (new_hotspot && access("run/offload_quota.state", F_OK) == 0)
            return fopen("run/hotspot_changed", mode);
        return fopen("run/hnc_state", mode);
    }
    if (!strcmp(path, "/data/local/hnc/run/hotspot_iface")) return fopen("run/hotspot_iface", mode);
    assert(!strcmp(path, "/proc/net/route"));
    return fopen("run/routes", mode);
}

int hnc_run_cmd_timeout(char *const args[], char *out, size_t cap, int budget)
{
    if (!strcmp(args[1], "tethering")) {
        if (dump) return snprintf(out, cap, "%s", dump);
        return shared ? snprintf(out, cap,
            "Tether state:\n  wlan1 - TetheredState - lastError = 0\n  Upstream wanted: true\n"
            "  Current upstream interface(s): %s\nLog:\n  Current upstream interface(s): [ccmni0]\n",
            shared) : -1;
    }
    assert(!strcmp(args[1], "route") && !strcmp(args[2], "get"));
    route_gets++;
    return routes ? snprintf(out, cap, "8.8.8.8 dev %s table 100 uid 0\n", samples[routes].name) : -1;
}

static long absent(void)
{
    errno = ENOENT;
    return -1;
}

static long fake_map(int cmd, union bpf_attr *a)
{
    if (cmd == BPF_OBJ_GET) {
        const char *path = (const char *)(uintptr_t)a->pathname;
        int is_flow = strstr(path, "tether_upstream4_map") && flow;
        if (!is_flow && !strstr(path, "tether_limit_map")) return absent();
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        assert(fd >= 0);
        if (is_flow) flow_fd = (unsigned)fd;
        else if ((unsigned)fd == flow_fd) flow_fd = 0;
        return fd;
    }
    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)a->info.info;
        info->type = BPF_MAP_TYPE_HASH;
        info->key_size = a->info.bpf_fd == flow_fd ? 40 : 4;
        info->value_size = a->info.bpf_fd == flow_fd ? 24 : 8;
        info->id = 101;
        info->max_entries = COUNT;
        return 0;
    }
    if (a->map_fd == flow_fd) {
        unsigned first = a->key ? *(unsigned char *)(uintptr_t)a->key : 0;
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (first >= (second_flow ? 2U : 1U)) return absent();
            memset((void *)(uintptr_t)a->next_key, (int)first + 1, 40);
            return 0;
        }
        assert(cmd == BPF_MAP_LOOKUP_ELEM);
        unsigned oif = first == 1 ? flow : second_flow;
        memcpy((void *)(uintptr_t)a->value, &oif, sizeof(oif));
        return 0;
    }
    uint32_t key = 0;
    if (a->key) memcpy(&key, (void *)(uintptr_t)a->key, sizeof(key));
    assert(key < COUNT);
    unsigned p = 0;
    while (p < length && seq[p] != key) p++;
    if (cmd == BPF_MAP_GET_NEXT_KEY) {
        unsigned i = p < length ? p + 1 : 0;
        if (interrupt_scan && i == 1) {
            errno = EIO;
            return -1;
        }
        if (i >= length) return absent();
        memcpy((void *)(uintptr_t)a->next_key, &seq[i], sizeof(key));
        return 0;
    }
    if (cmd == BPF_MAP_LOOKUP_ELEM) {
        if (p == length) return absent();
        memcpy((void *)(uintptr_t)a->value, &values[key], sizeof(*values));
        return 0;
    }
    if (cmd == BPF_MAP_DELETE_ELEM) {
        if (p == length) return absent();
        seq[p] = seq[--length];
        return 0;
    }
    assert(cmd == BPF_MAP_UPDATE_ELEM);
    if (p == length && a->flags == BPF_EXIST) return absent();
    if (p != length && a->flags == BPF_NOEXIST) {
        errno = EEXIST;
        return -1;
    }
    if (p == length) {
        assert(length < COUNT);
        seq[length++] = key;
    }
    memcpy(&values[key], (void *)(uintptr_t)a->value, sizeof(*values));
    updates++;
    return 0;
}

#define socket(...) (-1)
#define if_indextoname by_index
#define if_nametoindex by_name
#define fopen offline_input
#define syscall(n,cmd,attr,size) fake_map(cmd,attr)
#include "../upstream.c"
#undef fopen
#undef if_nametoindex
#undef socket
#include "../offload/adapter_bpf.c"
#undef if_indextoname
#undef syscall
#define HNC_SCHED_SYS_NET "sysnet"
#define RULES_JSON_PATH "data/rules.json"
#define APPS_JSON_PATH "data/app_limits.json"
#include "../scheduler.c"
int platform_probe(void) { return 0; }
static int ready(void) { return 0; }

static void fixture(const char *path, const char *data)
{
    FILE *f = fopen(path, "wx");
    assert(f && fputs(data, f) >= 0 && !fclose(f));
}

static unsigned primary(int refresh)
{
    hnc_offload_summary_t out;
    hnc_scheduler_get_summary(&out);
    if (refresh) {
        int64_t n = out.worker_refresh_count;
        hnc_scheduler_request_refresh();
        do {
            sched_yield();
            hnc_scheduler_get_summary(&out);
        } while (out.worker_refresh_count == n);
    }
    assert(out.limited_device_count == 1);
    return (unsigned)out.primary_upstream_ifindex;
}

static void test_switch(void)
{
    enum { OLD_FIRST, NEW_FIRST, FLOW, SHARED, LATER };
    for (int mode = OLD_FIRST; mode <= LATER; mode++) {
        // USB 下游在最前。先压制旧口，再换路由并发布新口配额。
        length = 2;
        seq[0] = 3;
        seq[1] = 1;
        values[3] = 876;
        values[1] = 321;
        routes = 1;
        flow = updates = route_gets = 0;
        assert(!hnc_scheduler_init());
        assert(primary(0) == 1 && updates == 1 && values[1] == 0);
        routes = 2;
        length = 3;
        values[2] = 654;
        seq[1] = mode == NEW_FIRST ? 2 : 1;
        seq[2] = mode == NEW_FIRST ? 1 : 2;
        if (mode == FLOW) {
            flow = 2;
            routes = 1;
        }
        if (mode == SHARED) {
            routes = 1;
            shared = "[ccmni1, v4-ccmni1]";
        }
        if (mode == LATER) routes = 0;
        unsigned selected = primary(1);
        assert(primary(1) == selected);
        if (mode == LATER) {
            assert(values[2] == 654 && updates == 1);
            routes = 2;
            selected = primary(1);
        }
        printf("切换场景 %d, %s 在前, 选择 %s, 路由查询 %u\n",
               mode, samples[seq[1]].name, samples[selected].name, route_gets);
        assert(selected == 2 && values[2] == 0 && updates == 2 && values[3] == 876);
        shared = NULL;
        assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
        assert(values[1] == 321 && values[2] == 654 && values[3] == 876);
        hnc_scheduler_shutdown();
    }
    puts("已归还原配额 ccmni0=321 ccmni1=654 ncm0=876");
}

static int detect(void)
{
    int selected = 0;
    char name[IFNAMSIZ] = {0};
    return upstream_detect_primary(&selected, name, sizeof(name)) == 0 ? selected : 0;
}

static void test_filters(void)
{
    for (unsigned i = 1; i < COUNT; i++) {
        length = flow = updates = 0;
        routes = i;
        assert(!hnc_scheduler_init());
        unsigned selected = primary(0), key = length ? seq[0] : 0;
        assert(selected == key && updates == (key > 0) && (!key || values[key] == 0));
        if (key) assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
        assert(!length);
        hnc_scheduler_shutdown();

        // 单独测试流表和配额表分支，不依赖命令回退。
        routes = 0;
        length = 1;
        seq[0] = i;
        values[i] = 111;
        int from_limit = detect();
        length = 0;
        flow = i;
        int from_flow = detect();
        int proc = looks_like_uplink_iface(samples[i].name);
        printf("#202 %-12s route=%-12s key=%-12s limit=%-12s flow=%-12s proc_filter=%d\n",
               samples[i].name, samples[selected].name, samples[key].name,
               samples[from_limit].name, samples[from_flow].name, proc);
        assert(proc == samples[i].physical);
        assert(selected == (samples[i].physical ? i : 0));
        assert((unsigned)from_limit == selected && (unsigned)from_flow == selected);
    }
}

static void test_ambiguous(void)
{
    length = 1;
    seq[0] = 1;
    values[1] = 0;
    routes = flow = 0;
    assert(!detect()); // 只有 HNC 之前置零的键
    length = 2;
    seq[1] = 2;
    values[2] = 789;
    assert(!detect());
    shared = "[ccmni1]";
    assert(detect() == 2);
    shared = "[ccmni0, ccmni1]";
    routes = 2;
    assert(!detect());
    shared = "[tailscale0]";
    assert(!detect());
    shared = NULL;
    routes = 0;
    flow = 1;
    second_flow = 2;
    assert(!detect());
    shared = "[ccmni1]";
    assert(detect() == 2);
    shared = NULL;
    flow = second_flow = 0;

    // 部分系统将上游字段与 Tether state 标题同级输出。本机路由仍在旧卡。
    routes = 1;
    dump = "Tethering:\n  Tether state:\n    wlan1 - TetheredState - lastError = 0\n"
           "  Upstream wanted: true\n  Current upstream interface(s): [ccmni1, v4-ccmni1]\n"
           "  Log:\n    Current upstream interface(s): [ccmni0]\n";
    assert(detect() == 2);
    dump = "Tether state:\nUpstream wanted: true\nCurrent upstream interface(s): [ccmni0, ccmni1]\n";
    assert(!detect());
    dump = "Tether state:\nUpstream wanted: false\nCurrent upstream interface(s): []\n";
    assert(!detect());
    dump = "Tether state:\nUpstream wanted: true\nCurrent upstream interface: ccmni1\n";
    assert(detect() == 2);
    dump = "Tether state:\n  Upstream wanted: true\n  Current upstream interface(s): [ccmni1]\n"
           "  Hardware offload:\n    Current upstream interface(s): [ccmni0]\n";
    assert(detect() == 2);
    dump = "Tether state:\n  Current upstream interface(s): [ccmni1]\n  Upstream wanted: true\n";
    assert(detect() == 2);
    dump = "Tether state:\n  Current upstream interface(s): [ccmni1]\n  Upstream wanted: false\n";
    assert(!detect());
    dump = "Tether state:\n  Current upstream interface(s): [ccmni1]\n";
    assert(!detect());
    dump = "Tether state:\n  Upstream wanted: true\n";
    assert(detect() == 1);
    dump = NULL;

    // 只读取到部分键时，不能凭首项或仅本机路由判断。
    routes = 1;
    interrupt_scan = 1;
    assert(!detect());
    seq[0] = 2;
    seq[1] = 1;
    assert(!detect());
    shared = "[ccmni1]";
    assert(detect() == 2);
    shared = NULL;
    interrupt_scan = 0;

    // 写入日志期间原 ifindex 已属于隧道，恢复后重查。
    length = updates = 0;
    routes = lose_index = 1;
    assert(!hnc_scheduler_init());
    assert(!updates && !length);
    lose_index = 0;
    assert(primary(1) == 1 && updates == 1);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
    hnc_scheduler_shutdown();
    assert(!length);

    // wlan0 的编号未变，但在日志落盘期间已经成为热点。
    routes = by_name("wlan0");
    new_hotspot = 1;
    updates = 0;
    assert(!hnc_scheduler_init());
    assert(!updates && !length);
    hnc_scheduler_shutdown();
    new_hotspot = 0;

    // 系统换了出口名称和配额，但 ifindex 未变，刷新仍应重新确认压制。
    seq[0] = flow = 1;
    length = 1;
    updates = routes = 0;
    values[1] = 123;
    assert(!hnc_scheduler_init());
    assert(primary(0) == 1 && updates == 1 && !values[1]);
    renamed = 1;
    values[1] = 789;
    assert(primary(1) == 1 && updates == 2 && !values[1]);
    assert(primary(1) == 1 && updates == 2);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK && values[1] == 789);
    hnc_scheduler_shutdown();
    renamed = flow = 0;

    // 日志写入期间编号和配额未变，名称换成另一个物理口，也要重新探测。
    renamed = 2;
    flow = 1;
    updates = 0;
    assert(!hnc_scheduler_init());
    assert(!updates && values[1] == 789);
    renamed = 1;
    assert(primary(1) == 1 && updates == 1 && !values[1]);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK && values[1] == 789);
    hnc_scheduler_shutdown();
    renamed = flow = 0;

    // 全局守卫也不能用隧道键冒充物理出口。
    assert(bpf_init() == OFFLOAD_OK);
    seq[0] = by_name("tailscale0");
    length = 1;
    values[seq[0]] = 345;
    updates = 0;
    assert(bpf_disable_global() != OFFLOAD_OK && !updates && values[seq[0]] == 345);
    seq[1] = 1;
    length = 2;
    values[1] = 456;
    assert(bpf_disable_global() == OFFLOAD_OK && updates == 1 && values[1] == 0 && values[seq[0]] == 345);
    assert(bpf_restore_global() == OFFLOAD_OK && values[1] == 456);
    bpf_shutdown();
}

static void publish_roles(const char *roles, int age)
{
    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"schema\":1,\"ts\":%lld,\"iface\":\"wlan1\",\"ifindex\":4,%s}\n",
        (long long)time(NULL) - age, roles);
    assert(n > 0 && (size_t)n < sizeof(json));
    fixture("run/iface.next", json);
    if (!switch_role) assert(!rename("run/iface.next", "run/iface_detect.json"));
}

static void test_downstream_roles(void)
{
    const struct { const char *name, *roles; } cases[] = {
        {"wlan0", "\"tethered\":[\"wlan1\",\"wlan0\"],\"local_only\":[]"},
        {"wlan0", "\"tethered\":[\"wlan1\"],\"local_only\":[\"wlan0\"]"},
        {"eth0", "\"tethered\":[\"wlan1\",\"eth0\"],\"local_only\":[],\"eth_tether\":[\"eth0\"]"}
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        unsigned other = by_name(cases[i].name);
        unsigned current = by_name("ccmni0");
        shared = "[ccmni0]";
        flow = second_flow = 0;
        for (unsigned keys = 1; keys <= 2; ++keys) {
            publish_roles(cases[i].roles, keys == 1 ? 0 : 1200);
            // 仅剩下游键时，手机自身默认路由仍在另一张卡。
            routes = keys == 1 ? by_name("ccmni1") : current;
            length = keys;
            seq[0] = other;
            seq[1] = current;
            values[other] = 321;
            values[current] = 654;
            updates = 0;
            assert(!hnc_scheduler_init());
            unsigned selected = primary(0);
            assert(hnc_scheduler_force_disable_global() == OFFLOAD_OK);
            printf("downstream=%s keys=%u selected=%s quota=%llu updates=%u\n",
                   cases[i].name, keys, samples[selected].name,
                   (unsigned long long)values[other], updates);
            assert(selected == current && values[other] == 321 && !values[current] && updates == 1);
            assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
            hnc_scheduler_shutdown();
            assert(length == keys && values[other] == 321 && (keys == 1 || values[current] == 654));
        }
        // 同一编号在配额日志写入时由上游转为下游，主热点保持 wlan1。
        shared = NULL;
        length = 1;
        routes = other;
        publish_roles("\"tethered\":[\"wlan1\"],\"local_only\":[],"
                      "\"default_route_ifaces\":[\"eth0\",\"wlan0\"]", 1200);
        assert(!hnc_scheduler_init() && primary(0) == other && !values[other]);
        assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK && values[other] == 321);
        hnc_scheduler_shutdown();
        switch_role = 1;
        publish_roles(cases[i].roles, 0);
        updates = 0;
        assert(!hnc_scheduler_init());
        assert(!switch_role && !updates && values[other] == 321);
        hnc_scheduler_shutdown();
        assert(access("run/offload_quota.state", F_OK) != 0);
    }
    assert(!unlink("run/iface_detect.json"));
    assert(!upstream_is_current((int)by_name("eth0"), "eth0"));
    assert(!mkfifo("run/iface_detect.json", 0600));
    assert(!upstream_is_current((int)by_name("wlan0"), "wlan0"));
    assert(upstream_is_current((int)by_name("ccmni0"), "ccmni0"));
    assert(!unlink("run/iface_detect.json"));
}

int main(int argc, char **argv)
{
    alarm(10);
    assert(setenv("HNC_DIR", ".", 1) == 0);
    assert(!mkdir("run", 0700) && !mkdir("data", 0700) && !mkdir("sysnet", 0700) && !mkdir("sysnet/wlan1", 0700));
    offload_adapter_t mock = adapter_bpf;
    mock.probe = ready;
    mock.refresh_active = NULL;
    g_adapters[0] = &mock;
    fixture("run/hnc_state", "ACTIVE:wlan1\n");
    fixture("run/hotspot_changed", "ACTIVE:wlan0\n");
    fixture("sysnet/wlan1/ifindex", "4\n");
    fixture("run/devices.flat", "02:00:00:00:00:01 192.0.2.20 wlan1\n");
    fixture(RULES_JSON_PATH, "{\"devices\":{\"02:00:00:00:00:01\":{\"mark_id\":3,\"limit_enabled\":true,\"down_mbps\":7}}}");
    if (argc == 1 || !strcmp(argv[1], "switch")) test_switch();
    if (argc == 1 || !strcmp(argv[1], "filters")) test_filters();
    if (argc == 1 || !strcmp(argv[1], "ambiguous")) test_ambiguous();
    if (argc == 1 || !strcmp(argv[1], "roles")) test_downstream_roles();
    puts("C checks OK");
    return 0;
}
