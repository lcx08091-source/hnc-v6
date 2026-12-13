/* 运行在独立临时目录，所有 BPF 调用均替换成内存表，无需 root 或真实网卡改动。 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static int present[8], fail_write, fail_iter, writes, flow_opens, probes;
static uint64_t quota[8];

static long fake_bpf(int cmd, union bpf_attr *attr)
{
    if (cmd == BPF_OBJ_GET) {
        flow_opens++;
        errno = ENOENT;
        return -1;
    }
    assert(attr->map_fd == 42);
    uint32_t key = attr->key ? *(uint32_t *)(uintptr_t)attr->key : 0;
    uint64_t *value = (uint64_t *)(uintptr_t)attr->value;
    assert(key < 8);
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
        if (!present[key]) { errno = ENOENT; return -1; }
        *value = quota[key];
        return 0;
    }
    if ((int)key == fail_write) { errno = EPERM; return -1; }
    writes++;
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

#define syscall(n,cmd,attr,size) fake_bpf(cmd,attr)
#include "../offload/adapter_bpf.c"
#undef syscall
#define RULES_JSON_PATH "data/rules.json"
#include "../scheduler.c"

int platform_probe(void) { return 0; }
int upstream_detect_primary(int *idx, char *name, size_t size)
{
    probes++;
    *idx = 1;
    snprintf(name, size, "mock0");
    return 0;
}

static void put(const char *path, const char *data)
{
    FILE *f = fopen(path, "w");
    assert(f && fputs(data, f) >= 0 && fclose(f) == 0);
}

static void test_quota(void)
{
    s.fd_limit = 42;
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
    assert(s.disabled_upstream_count == 2 && writes == 2 && flow_opens > 0);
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
}

static int disabled;
static offload_err_t fake_disable(void) { disabled++; return OFFLOAD_OK; }
static offload_err_t fake_empty(void) { return OFFLOAD_EEMPTY; }
static void test_scheduler(void)
{
    extern offload_adapter_t adapter_null;
    const char *mac = "aa:bb:cc:dd:ee:01";
    const char *rules = "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true}}}";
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
    put("run/hnc_state", "ACTIVE:lo\n");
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
             "\"hotspot_iface\":\"lo\",\"clients_online\":0,\"known\":true}", (long long)time(NULL));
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
    put("run/hnc_state", "ACTIVE:lo\n");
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
    hnc_scheduler_notify_device_limit_changed("aa:bb:cc:dd:ee:01", 1);
    hnc_scheduler_get_summary(&out);
    assert(strcmp(out.adapter_name, "delayed") == 0 && out.limited_device_count == 1);
    hnc_scheduler_shutdown();

    /* 启动时已经有待执行规则，映射就绪后只需刷新即可重选并补挂。 */
    ready = 0;
    put(RULES_JSON_PATH, "{\"devices\":{\"aa:bb:cc:dd:ee:01\":{\"limit_enabled\":true}}}");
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

int main(void)
{
    assert(setenv("HNC_DIR", ".", 1) == 0);
    assert(mkdir("run", 0700) == 0 && mkdir("data", 0700) == 0);
    test_quota();
    test_scheduler();
    test_late_adapter();
    puts("OK test_offload_power");
    return 0;
}
