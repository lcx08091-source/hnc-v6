/* 运行在独立临时目录，所有 BPF 调用均替换成内存表，无需 root 或真实网卡改动。 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <errno.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <stdint.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int present[8], fail_write, fail_iter, writes, flow_opens;
static atomic_int probes, route_index = 1;
static uint64_t quota[8];
static int ignore_write, reject_readback, limit_fd, reject_limit, limit_type = BPF_MAP_TYPE_HASH;
static uint32_t map_id = 77;
static int stats_fd, have_stats, stats_bad_lookup, stats_iter_error, stats_reject;
static uint32_t stats_id = 80;
static uint64_t sample = 500;

static int needs_zero_seed;

static long fake_bpf(int cmd, union bpf_attr *attr)
{
    if (cmd == BPF_OBJ_GET) {
        const char *path = (const char *)(uintptr_t)attr->pathname;
        if (strstr(path, "tether_limit_map")) {
            if (reject_limit) { errno = EPERM; return -1; }
            limit_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            assert(limit_fd >= 0);
            return limit_fd;
        }
        if (strstr(path, "tether_stats_map")) {
            if (!have_stats) { errno = ENOENT; return -1; }
            stats_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            assert(stats_fd >= 0);
            return stats_fd;
        }
        flow_opens++;
        errno = ENOENT;
        return -1;
    }
    int stats = (int)attr->map_fd == stats_fd && have_stats;
    assert((int)attr->map_fd == limit_fd || stats);
    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)attr->info.info;
        info->id = stats ? stats_id : map_id;
        info->type = stats ? BPF_MAP_TYPE_HASH : (uint32_t)limit_type;
        info->key_size = sizeof(uint32_t);
        info->value_size = stats ? (stats_reject ? 512U : 48U) : sizeof(uint64_t);
        info->max_entries = 16;
        return 0;
    }
    if (needs_zero_seed && cmd == BPF_MAP_GET_NEXT_KEY && !attr->key) {
        errno = ENOENT;
        return -1;
    }
    uint32_t key = attr->key ? *(uint32_t *)(uintptr_t)attr->key : 0;
    uint64_t *value = (uint64_t *)(uintptr_t)attr->value;
    assert(key < 8);
    if (stats) {
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (key) { errno = stats_iter_error ? EIO : ENOENT; return -1; }
            *(uint32_t *)(uintptr_t)attr->next_key = 1;
            return 0;
        }
        assert(cmd == BPF_MAP_LOOKUP_ELEM);
        if (stats_bad_lookup) { errno = EPERM; return -1; }
        value[1] = sample;
        return 0;
    }
    if (cmd == BPF_MAP_GET_NEXT_KEY) {
        if (key && (int)key == fail_iter) { errno = EIO; return -1; }
        while (++key < 8) {
            if (present[key]) {
                *(uint32_t *)(uintptr_t)attr->next_key = key;
                return 0;
            }
        }
        errno = ENOENT;
        return -1;
    }
    if (cmd == BPF_MAP_LOOKUP_ELEM) {
        if (reject_readback && quota[key] == 0) { errno = EPERM; return -1; }
        if (!present[key]) { errno = ENOENT; return -1; }
        *value = quota[key];
        return 0;
    }
    if ((int)key == fail_write) { errno = EPERM; return -1; }
    writes++;
    if (ignore_write) return 0;
    if (cmd == BPF_MAP_DELETE_ELEM) {
        assert(present[key]);
        present[key] = 0;
    } else {
        assert(cmd == BPF_MAP_UPDATE_ELEM);
        assert(attr->flags == (present[key] ? BPF_EXIST : BPF_NOEXIST));
        present[key] = 1;
        quota[key] = *value;
    }
    return 0;
}

static char *mock_ifname(unsigned idx, char iface[IFNAMSIZ])
{
    if (!idx || idx >= 8) return NULL;
    snprintf(iface, IFNAMSIZ, "mock%u", idx);
    return iface;
}

#define syscall(n,cmd,attr,size) fake_bpf(cmd,attr)
#define if_indextoname mock_ifname
#include "../offload/adapter_bpf.c"
#undef if_indextoname
#undef syscall
#define HNC_SCHED_SYS_NET "sysnet"
#define RULES_JSON_PATH "data/rules.json"
#define APPS_JSON_PATH "data/app_limits.json"
#include "../scheduler.c"

int platform_probe(void) { return 0; }
/* 本夹具的 1..7 都是已确认的模拟物理出口。真实识别另由上游联测覆盖。 */
int upstream_is_current(int idx, const char *expected)
{
    char iface[IFNAMSIZ];
    return mock_ifname((unsigned)idx, iface) && (!expected || !strcmp(expected, iface));
}
int upstream_detect_primary(int *idx, char *name, size_t size)
{
    probes++;
    *idx = atomic_load(&route_index);
    if (*idx <= 0) return -1;
    snprintf(name, size, "mock%d", *idx);
    return 0;
}

static void put(const char *path, const char *data)
{
    FILE *f = fopen(path, "w");
    assert(f && fputs(data, f) >= 0 && fclose(f) == 0);
}

static void test_quota(void)
{
    assert(bpf_init() == OFFLOAD_OK && bpf_self_check() == OFFLOAD_OK);
    present[1] = present[2] = present[3] = 1;
    quota[1] = 12345;
    quota[2] = UINT64_MAX;
    quota[3] = 0;
    fail_write = 2;
    assert(bpf_disable_global() != OFFLOAD_OK);
    assert(quota[1] == 0 && quota[2] == UINT64_MAX && !s.globally_disabled);
    assert(s.disabled_upstream_count == 1 && access("run/offload_guard.ipc", F_OK) == 0);
    fail_write = 0;
    assert(bpf_disable_global() == OFFLOAD_OK);
    /* 与上游识别相同，部分系统的空指针首查无法取得首键。 */
    needs_zero_seed = 1;
    assert(bpf_disable_global() == OFFLOAD_OK && s.globally_disabled);
    needs_zero_seed = 0;
    /* 外部系统的 flow 表不能无条件清空，任何打开尝试都应失败测试。 */
    assert(s.disabled_upstream_count == 2 && writes == 2 && flow_opens == 0);
    int previous = flow_opens;
    assert(bpf_disable_global() == OFFLOAD_OK && writes == 2 && flow_opens == previous);
    fail_iter = 1;
    assert(bpf_disable_global() != OFFLOAD_OK && !s.globally_disabled);
    fail_iter = 0;
    assert(bpf_disable_upstream(4) == OFFLOAD_OK && present[4]);
    /* 外部设置、新键、预先为零的键均不得写回。失败的原始配额保留下次重试。 */
    quota[2] = 678;
    present[5] = 1;
    quota[5] = 909;
    fail_write = 1;
    assert(bpf_restore_global() == OFFLOAD_EPERM && s.disabled_upstream_count == 1);
    assert(!present[4] && quota[2] == 678 && quota[3] == 0 && quota[5] == 909);
    fail_write = 0;
    assert(bpf_restore_global() == OFFLOAD_OK && quota[1] == 12345);
    assert(bpf_restore_global() == OFFLOAD_EEMPTY && s.disabled_upstream_count == 0);
    assert(bpf_disable_upstream(1) == OFFLOAD_OK);
    present[1] = 0;
    assert(bpf_restore_upstream(1) == OFFLOAD_OK && !present[1]);
    assert(bpf_restore_upstream(3) == OFFLOAD_OK && quota[3] == 0);
    bpf_shutdown();
}

static void test_quota_recovery(void)
{
    const char *ledger = "run/offload_quota.state";
    assert(bpf_init() == OFFLOAD_OK);
    present[1] = 1;
    quota[1] = 234;
    assert(bpf_disable_upstream(1) == OFFLOAD_OK && quota[1] == 0);
    assert(bpf_disable_upstream(4) == OFFLOAD_OK && present[4]);
    assert(access(ledger, F_OK) == 0);
    bpf_shutdown();
    s.disabled_upstream_count = 0; /* 模拟进程消失，内核表与文件仍在。 */
    s.limit_map_id = 0;
    assert(bpf_init() == OFFLOAD_OK && s.disabled_upstream_count == 2);
    assert(bpf_restore_global() == OFFLOAD_OK && quota[1] == 234 && !present[4]);
    assert(access(ledger, F_OK) != 0);
    assert(bpf_disable_upstream(1) == OFFLOAD_OK && quota[1] == 0);
    int before = writes;
    map_id++; /* 名字和键相同，系统已重建映射。 */
    assert(bpf_restore_global() == OFFLOAD_EEMPTY && writes == before && quota[1] == 0);
    assert(access(ledger, F_OK) != 0);

    /* 测试内核拒绝、保存失败、读回失败及命令成功但未生效。 */
    quota[1] = 459;
    reject_limit = 1;
    assert(bpf_disable_upstream(1) == OFFLOAD_EPERM && writes == before);
    reject_limit = 0;
    assert(mkdir(ledger, 0700) == 0);
    assert(bpf_disable_upstream(1) != OFFLOAD_OK && writes == before);
    assert(rmdir(ledger) == 0);
    ignore_write = 1;
    assert(bpf_disable_upstream(1) != OFFLOAD_OK && quota[1] == 459);
    ignore_write = 0;
    reject_readback = 1;
    assert(bpf_disable_upstream(1) != OFFLOAD_OK && quota[1] == 0);
    reject_readback = 0;
    ignore_write = 1;
    assert(bpf_restore_global() != OFFLOAD_OK && access(ledger, F_OK) == 0);
    ignore_write = 0;
    assert(bpf_restore_global() == OFFLOAD_OK && quota[1] == 459);
    assert(access(ledger, F_OK) != 0);
    bpf_shutdown();

    put(ledger, "bad-data");
    assert(chmod(ledger, 0600) == 0);
    assert(bpf_init() != OFFLOAD_OK);
    assert(access(ledger, F_OK) == 0 && unlink(ledger) == 0);
    limit_type = BPF_MAP_TYPE_PERCPU_HASH;
    assert(bpf_init() != OFFLOAD_OK);
    limit_type = BPF_MAP_TYPE_HASH;
    assert(flow_opens == 0);
}

/* 可重复的短序列覆盖多设备、重启和用户修改。系统端独立记录预期原值。 */
static void test_quota_sequence(void)
{
    uint32_t seed = 0x6202026U;
    int old_present[8];
    uint64_t old_quota[8];
    assert(bpf_init() == OFFLOAD_OK);
    for (int n = 0; n < 64; ++n) {
        memcpy(old_present, present, sizeof(present));
        memcpy(old_quota, quota, sizeof(quota));
        for (int k = 0; k < 12; ++k) {
            seed = seed * 1664525U + 1013904223U;
            int i = (int)((seed >> 16) % 7U + 1U);
            if ((seed & 3U) == 0) {
                present[i] = old_present[i] = 1;
                quota[i] = old_quota[i] = (uint64_t)seed + 5;
            } else if ((seed & 7U) == 1) {
                present[i] = old_present[i] = 0;
            } else {
                assert(bpf_disable_upstream(i) == OFFLOAD_OK);
                assert(present[i] && quota[i] == 0);
            }
        }
        bpf_shutdown();
        s.disabled_upstream_count = 0;
        assert(bpf_init() == OFFLOAD_OK);
        offload_err_t rc = bpf_restore_global();
        assert(rc == OFFLOAD_OK || rc == OFFLOAD_EEMPTY);
        for (int i = 1; i <= 7; ++i) {
            assert(present[i] == old_present[i]);
            if (present[i]) assert(quota[i] == old_quota[i]);
        }
    }
    bpf_shutdown();
}

static int sample_fault;
static int next_sample(int seconds)
{
    assert(seconds == 5);
    switch (sample_fault) {
        case 1: stats_id++; break;
        case 2: stats_iter_error = 1; break;
        case 3: stats_bad_lookup = 1; break;
        case 4: sample = 1; break;
        case 5: have_stats = 0; break;
        case 6: return -1;
        case 7: return 0;
    }
    sample += 2000000;
    return 0;
}

static void test_sample_recovery(void)
{
    offload_set_sleep_fn(next_sample);
    have_stats = 1;
    stats_reject = 1;
    /* 独立统计表失配只能关闭该采样，不能阻止已经验证的配额能力。 */
    assert(bpf_init() == OFFLOAD_OK && bpf_self_check() == OFFLOAD_OK);
    assert(bpf_refresh_active() != OFFLOAD_OK);
    stats_reject = 0;
    sample = 10000000;
    assert(bpf_refresh_active() == OFFLOAD_OK && s.cached_active == 1);
    needs_zero_seed = 1;
    assert(bpf_refresh_active() == OFFLOAD_OK && s.cached_active == 1);
    needs_zero_seed = 0;
    for (sample_fault = 1; sample_fault <= 6; ++sample_fault) {
        sample = 10000000;
        assert(bpf_refresh_active() != OFFLOAD_OK);
        have_stats = 1;
        stats_iter_error = stats_bad_lookup = 0;
    }
    sample = 0;
    assert(bpf_refresh_active() == OFFLOAD_OK && !s.cached_active && !s.cached_delta_bytes);
    bpf_shutdown();
    offload_set_sleep_fn(NULL);
    have_stats = 0;
}

static int disabled;
static offload_err_t fake_disable(void) { disabled++; return OFFLOAD_OK; }
static offload_err_t fake_empty(void) { return OFFLOAD_EEMPTY; }
static void test_scheduler(void)
{
    extern offload_adapter_t adapter_null;
    const char *mac = "aa:bb:cc:dd:ee:01";
    const char *rules = "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"limit_enabled\":true,\"down_mbps\":5}}}";
    assert(adapter_null.disable_global() == OFFLOAD_ENOTSUP);
    assert(adapter_null.restore_global() == OFFLOAD_EEMPTY);
    offload_adapter_t mock = adapter_null;
    mock.granularity = OFFLOAD_GRAN_GLOBAL;
    mock.disable_global = fake_disable;
    g_adapters[0] = &mock;
    put(RULES_JSON_PATH, rules);
    put("run/offload_guard.state", "fallback=1\n");
    put("run/hnc_state", "PENDING\n");
    assert(hnc_scheduler_init() == 0 && !disabled && !probes);
    hnc_scheduler_notify_device_limit_changed(mac, 1);
    assert(!sched.limited_count && hnc_scheduler_force_disable_global() == OFFLOAD_EAGAIN);
    hnc_scheduler_shutdown();
    put("run/hnc_state", "ACTIVE:wlan2\n");
    put("data/hnc.paused", "1\n");
    assert(hnc_scheduler_init() == 0 && !disabled && !probes);
    hnc_scheduler_shutdown();
    assert(unlink("data/hnc.paused") == 0);
    put(RULES_JSON_PATH, "{\"clsact_bpf_mode\":\"off\",\"devices\":{}}");
    assert(hnc_scheduler_init() == 0 && !disabled && !probes);
    hnc_scheduler_notify_device_limit_changed(mac, 1);
    assert(!sched.limited_count && hnc_scheduler_force_disable_global() == OFFLOAD_ENOTSUP);
    hnc_scheduler_shutdown();
    put(RULES_JSON_PATH, rules);
    put("run/offload_guard.state", "fallback=1\nqos_only=1\n");
    char snapshot[256];
    snprintf(snapshot, sizeof(snapshot), "{\"ts\":%lld,\"level\":\"no_clients\",\"hotspot_active\":true,"
             "\"hotspot_iface\":\"wlan2\",\"clients_online\":0,\"known\":true}", (long long)time(NULL));
    put("run/activity.json", snapshot);
    assert(hnc_scheduler_init() == 0 && !disabled && !probes && !sched.limited_count);
    hnc_scheduler_shutdown();
    put("run/offload_guard.state", "fallback=0\n");
    put(RULES_JSON_PATH, "{\"blacklist\":[\"aa:bb:cc:dd:ee:01\"]}");
    assert(hnc_scheduler_init() == 0 && disabled == 1 && sched.limited_count == 1);
    hnc_scheduler_shutdown();
    put(RULES_JSON_PATH, rules);
    put("run/devices.flat", "connected\n");
    assert(hnc_scheduler_init() == 0 && disabled == 2 && sched.limited_count == 1);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_EEMPTY && sched.limited_count == 0);
    /* 仅测试重试状态机，阻止工作线程参与拨动计数。 */
    pthread_mutex_lock(&sched.worker_lock);
    sched.worker_should_stop = 1;
    pthread_cond_signal(&sched.worker_cond);
    pthread_mutex_unlock(&sched.worker_lock);
    assert(pthread_join(sched.worker_tid, NULL) == 0);
    sched.worker_started = 0;
    mock.disable_global = fake_empty;
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_EEMPTY);
    sched.eempty_fast_credits = 1;
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_EEMPTY && sched.eempty_fast_credits == 1);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_EEMPTY && !sched.eempty_retry_pending);
    hnc_scheduler_shutdown();
    g_adapters[0] = &adapter_null;
    offload_set_active_adapter(NULL);
}

/* 开机时内核映射未创建。只在有需要时重新选举，失败时不执行写入。 */
static int ready, adapter_attempts, invalid_schema, adapter_shutdowns;
static offload_err_t delayed_init(void)
{
    adapter_attempts++;
    return ready ? OFFLOAD_OK : OFFLOAD_ENOENT;
}
static offload_err_t delayed_check(void)
{
    return invalid_schema ? OFFLOAD_EINVAL : OFFLOAD_OK;
}
static void delayed_shutdown(void) { adapter_shutdowns++; }

static void test_late_adapter(void)
{
    extern offload_adapter_t adapter_null;
    offload_adapter_t mock = adapter_null;
    mock.name = "delayed";
    mock.granularity = OFFLOAD_GRAN_GLOBAL;
    mock.disable_global = fake_disable;
    mock.init = delayed_init;
    mock.self_check = delayed_check;
    mock.shutdown = delayed_shutdown;
    g_adapters[0] = &mock;
    put(RULES_JSON_PATH, "{\"clsact_bpf_mode\":\"auto\"}");
    put("run/hnc_state", "PENDING\n");
    put("run/offload_guard.state", "fallback=0\n");
    int start = disabled;
    assert(hnc_scheduler_init() == 0 && adapter_attempts == 1);
    ready = 1;
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_EAGAIN && adapter_attempts == 1);
    put("run/hnc_state", "ACTIVE:wlan2\n");
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_OK);
    hnc_offload_summary_t out;
    hnc_scheduler_get_summary(&out);
    assert(strcmp(out.adapter_name, "delayed") == 0 && disabled == start + 1 && adapter_attempts == 2);
    hnc_scheduler_shutdown();

    invalid_schema = 1;
    int stops = adapter_shutdowns;
    assert(hnc_scheduler_init() == 0);
    for (int i = 0; i < 100; ++i) {
        assert(hnc_scheduler_force_disable_global() == OFFLOAD_ENOTSUP);
    }
    assert(adapter_attempts == 4 && adapter_shutdowns == stops + 2 && disabled == start + 1);
    hnc_scheduler_shutdown();

    ready = invalid_schema = 0;
    assert(hnc_scheduler_init() == 0);
    ready = 1;
    /* 调用方先提交配置，再异步通知；已删除的设备不能凭延迟提示重新启用。 */
    hnc_scheduler_notify_device_limit_changed("aa:bb:cc:dd:ee:01", 1);
    hnc_scheduler_get_summary(&out);
    assert(out.limited_device_count == 0 && disabled == start + 1);
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true,\"mark_id\":1,\"down_mbps\":5}}}");
    hnc_scheduler_notify_device_limit_changed("aa:bb:cc:dd:ee:01", 1);
    hnc_scheduler_get_summary(&out);
    assert(strcmp(out.adapter_name, "delayed") == 0 && out.limited_device_count == 1);
    hnc_scheduler_shutdown();

    /* 启动时已经有待执行规则，映射就绪后只需刷新即可重选并补挂。 */
    ready = 0;
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"limit_enabled\":true,\"down_mbps\":5}}}");
    assert(hnc_scheduler_init() == 0);
    hnc_scheduler_get_summary(&out);
    char json[2048];
    assert(hnc_scheduler_summary_to_json(&out, json, sizeof(json)) > 0);
    assert(strstr(json, "\"sample_available\":false") && out.limited_device_count == 1);
    start = disabled;
    ready = 1;
    hnc_scheduler_request_refresh();
    for (int i = 0; i < 1000; i++) {
        hnc_scheduler_get_summary(&out);
        if (out.worker_refresh_count > 0) break;
        usleep(1000);
    }
    assert(out.worker_refresh_count == 1 && strcmp(out.adapter_name, "delayed") == 0);
    assert(out.sample_error == OFFLOAD_OK && disabled == start + 1);
    hnc_scheduler_shutdown();
    g_adapters[0] = &adapter_null;
    offload_set_active_adapter(NULL);
}

/* 主线程配置 + 真实 worker 与 BPF 适配器联动。仅替换探测和内核映射。 */
static int probe_ready(void) { return 0; }

static hnc_offload_summary_t refresh_route(int index)
{
    hnc_offload_summary_t out;
    atomic_store(&route_index, index);
    hnc_scheduler_get_summary(&out);
    int64_t before = out.worker_refresh_count;
    hnc_scheduler_request_refresh();
    for (int i = 0; i < 1500; ++i) {
        hnc_scheduler_get_summary(&out);
        if (out.worker_refresh_count > before && (index <= 0 || out.primary_upstream_ifindex == index)) return out;
        usleep(1000);
    }
    assert(0 && "scheduler did not refresh");
    return out;
}

static void check_quotas(uint64_t q1, uint64_t q2)
{
    BPF_LOCK();
    assert(quota[1] == q1 && quota[2] == q2);
    BPF_UNLOCK();
}

static void test_reconcile(void)
{
    extern offload_adapter_t adapter_null;
    const char *mac = "aa:bb:cc:dd:ee:01";
    const char *sqm = "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"sqm_enabled\":true}}}";
    const char *active = "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"limit_enabled\":true,\"down_mbps\":5}}}";
    offload_adapter_t mock = adapter_bpf;
    mock.probe = probe_ready;
    g_adapters[0] = &mock;
    offload_set_active_adapter(NULL);
    memset(present, 0, sizeof(present));
    present[1] = present[2] = 1;
    quota[1] = 111;
    quota[2] = 222;
    put("run/hnc_state", "ACTIVE:wlan2\n");
    put("run/offload_guard.state", "fallback=1\nqos_only=1\n");
    put(RULES_JSON_PATH, "{\"devices\":{}}");
    int before = writes;
    assert(hnc_scheduler_init() == 0);
    assert(unlink("sysnet/wlan2/ifindex") == 0);
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_EAGAIN);
    put("sysnet/wlan2/ifindex", "7\n");
    int generation = 0;
    assert(hotspot_state(&generation) == AP_ACTIVE && generation == 7);
    put("sysnet/wlan2/ifindex", "8\n");
    assert(hotspot_state(&generation) == AP_OFF);
    hnc_scheduler_notify_device_limit_changed(mac, 1); /* 已被清除的迟到通知 */
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"limit_enabled\":true,"
                         "\"down_mbps\":5,\"limit_pending_sync\":true,\"delay_enabled\":true,\"delay_pending_sync\":true}}}");
    hnc_scheduler_notify_device_limit_changed(mac, 1);
    hnc_offload_summary_t out = refresh_route(1);
    assert(!out.limited_device_count && !out.disabled_upstream_count && writes == before);
    check_quotas(111, 222);

    /* 接受配置意图不代表完成配额写入。关停指令即使丢失，新上游也不得接管。 */
    BPF_LOCK(); reject_limit = 1; BPF_UNLOCK();
    put(RULES_JSON_PATH, active);
    hnc_scheduler_notify_device_limit_changed(mac, 1);
    hnc_scheduler_get_summary(&out);
    assert(out.limited_device_count == 1 && !out.disabled_upstream_count);
    assert(out.last_quota_error == OFFLOAD_EPERM);
    char json[2048];
    assert(hnc_scheduler_summary_to_json(&out, json, sizeof(json)) > 0);
    assert(strstr(json, "\"last_quota_operation\":\"disable_primary\"") &&
           strstr(json, "\"last_quota_status\":\"EPERM\""));
    put(RULES_JSON_PATH, "{\"clsact_bpf_mode\":\"off\",\"devices\":{}}");
    BPF_LOCK(); reject_limit = 0; BPF_UNLOCK();
    out = refresh_route(2);
    assert(!out.limited_device_count && !out.disabled_upstream_count);
    check_quotas(111, 222);

    /* 上游探测失败时，不得使用缓存的 2，也不能擅自退化到整个映射。 */
    put(RULES_JSON_PATH, sqm);
    out = refresh_route(-1);
    assert(out.limited_device_count == 1 && out.last_quota_error == OFFLOAD_EAGAIN);
    check_quotas(111, 222);
    out = refresh_route(2);
    assert(out.limited_device_count == 1 && out.disabled_upstream_count == 1);
    check_quotas(111, 0);
    put("run/offload_guard.state", "fallback=0\n");
    hnc_scheduler_notify_device_limit_changed(mac, 0); /* 限速已清，SQM 仍开 */
    check_quotas(111, 0);

    /* 归还失败保留日志，成功后不得因旧配置和换上游立刻重写。 */
    BPF_LOCK(); fail_write = 2; BPF_UNLOCK();
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_EPERM);
    assert(access("run/offload_quota.state", F_OK) == 0);
    BPF_LOCK(); fail_write = 0; BPF_UNLOCK();
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
    assert(access("run/offload_quota.state", F_OK) != 0);
    out = refresh_route(1);
    assert(!out.limited_device_count && !out.disabled_upstream_count);
    check_quotas(111, 222);

    /* 关停期间 guard 已归还。工作线程错过了短暂的关闭，重开也能补偿。 */
    put("run/hnc_state", "PENDING\n");
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_EEMPTY);
    put("run/hnc_state", "ACTIVE:wlan2\n");
    out = refresh_route(1);
    assert(out.limited_device_count == 1 && out.disabled_upstream_count == 1);
    check_quotas(0, 222);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
    check_quotas(111, 222);

    /* 旧连接策略变更后重试不会把新出现的上游也压制。 */
    put(RULES_JSON_PATH, "{}");
    put("run/conn_blocks.flat", "owned\n");
    assert(hnc_scheduler_force_disable_global() == OFFLOAD_OK);
    check_quotas(0, 0);
    assert(unlink("run/conn_blocks.flat") == 0);
    BPF_LOCK(); quota[2] = 777; BPF_UNLOCK();
    out = refresh_route(2);
    assert(!out.limited_device_count);
    check_quotas(0, 777);
    assert(hnc_scheduler_force_restore_global() == OFFLOAD_OK);
    check_quotas(111, 777);
    hnc_scheduler_shutdown();

    /* 反序接收清除通知时，当前已上线的旧版限速仍需生效。 */
    assert(hnc_scheduler_init() == 0);
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":7,\"down_mbps\":8}}}");
    hnc_scheduler_notify_device_limit_changed(mac, 0);
    check_quotas(111, 0);
    put(RULES_JSON_PATH, "{}");
    /* worker 先于清除通知看到配置，意图已经归零，仍有本模块需归还的配额。 */
    out = refresh_route(2);
    assert(!out.limited_device_count && out.disabled_upstream_count == 1);
    hnc_scheduler_notify_device_limit_changed(mac, 0);
    check_quotas(111, 777);
    hnc_scheduler_shutdown();

    /* 仅有 app_limits.json，无 flat 和设备级规则，也要能重建策略。 */
    put(APPS_JSON_PATH, "{\"version\":1,\"items\":[{\"mac\":\"aa:bb:cc:dd:ee:01\",\"app_id\":\"douyin\",\"down_mbps\":5}]}");
    assert(hnc_scheduler_init() == 0);
    hnc_scheduler_get_summary(&out);
    assert(out.limited_device_count == 1 && out.disabled_upstream_count == 1);
    check_quotas(111, 0);
    put(APPS_JSON_PATH, "{\"version\":1,\"items\":[]}");
    hnc_scheduler_notify_device_limit_changed(mac, 0);
    check_quotas(111, 777);
    hnc_scheduler_shutdown();
    g_adapters[0] = &adapter_null;
    offload_set_active_adapter(NULL);
    assert(unlink(APPS_JSON_PATH) == 0);
}

static void test_policy_fail_closed(void)
{
    struct policy p;
    const char *bad[] = {
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true,\"limit_enabled\":false}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"delay_enabled\":true,\"loss_pct\":101}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true,\"down_mbps\":0.0001}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true,\"down_mbps\":\"0x20\"}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"sqm_enabled\":true},\"AA:BB:CC:DD:EE:01\":{}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"down_mbps\":0.001}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"down_mbps\":1.0001}}}",
        "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1},\"aa:bb:cc:dd:ee:02\":{\"mark_id\":1}}}",
        "{\"clsact_bpf_mode\":\"bad\"}", NULL
    };
    for (int i = 0; bad[i]; i++) {
        put(RULES_JSON_PATH, bad[i]);
        assert(!load_policy(&p));
    }
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":\"7\",\"up_mbps\":\"0.064\"}}}");
    assert(load_policy(&p) && p.count == 1);
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"limit_enabled\":true},"
                         "\"aa:bb:cc:dd:ee:02\":{\"limit_enabled\":true,\"down_mbps\":1},"
                         "\"aa:bb:cc:dd:ee:03\":{\"mark_id\":2,\"limit_enabled\":false,\"up_mbps\":3}}}");
    assert(load_policy(&p) && p.count == 0);
    put(RULES_JSON_PATH, "{\"extension\":{\"clsact_bpf_mode\":\"on\",\"limit_enabled\":true},"
                         "\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"delay_enabled\":true,\"loss_pct\":0}}}");
    assert(load_policy(&p) && p.mode == GUARD_AUTO && p.count == 0);
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"mark_id\":1,\"delay_enabled\":true,\"loss_pct\":0.01}}}");
    assert(load_policy(&p) && p.count == 1);
    put(APPS_JSON_PATH, "{\"items\":[{\"mac\":\"aa:bb:cc:dd:ee:01\",\"app_id\":\"qq\",\"down_mbps\":5},"
                         "{\"mac\":\"AA-BB-CC-DD-EE-01\",\"app_id\":\"qq\",\"down_mbps\":0}]}");
    assert(!load_policy(&p) && unlink(APPS_JSON_PATH) == 0);
    assert(unlink(RULES_JSON_PATH) == 0 && mkfifo(RULES_JSON_PATH, 0600) == 0);
    assert(!load_policy(&p));
    assert(unlink(RULES_JSON_PATH) == 0 && symlink("hnc.paused", RULES_JSON_PATH) == 0);
    assert(!load_policy(&p));
}

int main(void)
{
    assert(setenv("HNC_DIR", ".", 1) == 0);
    assert(mkdir("run", 0700) == 0 && mkdir("data", 0700) == 0);
    assert(mkdir("sysnet", 0700) == 0 && mkdir("sysnet/wlan2", 0700) == 0);
    put("sysnet/wlan2/ifindex", "7\n");
    test_quota();
    test_quota_recovery();
    test_quota_sequence();
    test_sample_recovery();
    test_scheduler();
    test_late_adapter();
    test_reconcile();
    test_policy_fail_closed();
    puts("OK test_offload_power");
    return 0;
}
