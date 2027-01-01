/* offload/adapter_bpf.c — HNC v5.40.0 AOSP BPF tethering offload adapter
 *
 * 平台覆盖:
 *   - 高通 SDM/SM 系列 + 联发科 Dimensity + 展锐/Pixel Android 11–16 (AOSP BPF tethering)
 *   - 任何带 Mainline Connectivity/Tethering APEX 的 ROM 实现 (ColorOS/HyperOS/PixelOS/OneUI)
 *
 * 限制只写已知上游配额并记录原值。禁止清空 Android 拥有的转发记录，
 * 也不按接口名称猜测未知上游。空表由调度器限频重试。
 *
 * SPDX-License-Identifier: GPL-2.0
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "adapter.h"
#include "quota_journal.h"
#include "../upstream.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <sys/stat.h>
#include <sys/syscall.h>

#include <linux/bpf.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define HNC_BPF_OBJ_GET_INFO_BY_FD 15

/* ══════════════════════════════════════════════════════════
 * bpf() syscall wrapper (static hnc_bpf_* 命名杜绝与 libbpf.a 符号冲突)
 * ══════════════════════════════════════════════════════════ */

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

static inline uint64_t hnc_ptr_to_u64(const void *ptr)
{
    return (uint64_t)(uintptr_t)ptr;
}

static inline long hnc_sys_bpf(int cmd, union bpf_attr *attr, unsigned int size)
{
    return syscall(__NR_bpf, cmd, attr, size);
}

#ifndef BPF_F_RDONLY
#define BPF_F_RDONLY (1U << 3)
#endif

static int hnc_bpf_obj_get(const char *pathname)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname = hnc_ptr_to_u64(pathname);
    return (int)hnc_sys_bpf(BPF_OBJ_GET, &attr, sizeof(attr));
}

static int hnc_bpf_obj_get_rdonly_prefer(const char *pathname)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.pathname   = hnc_ptr_to_u64(pathname);
    attr.file_flags = BPF_F_RDONLY;
    int fd = (int)hnc_sys_bpf(BPF_OBJ_GET, &attr, sizeof(attr));
    if (fd >= 0)
        return fd;
    return hnc_bpf_obj_get(pathname);
}

static int hnc_bpf_map_lookup_elem(int fd, const void *key, void *value)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key    = hnc_ptr_to_u64(key);
    attr.value  = hnc_ptr_to_u64(value);
    return (int)hnc_sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr));
}

static int hnc_bpf_map_update_elem(int fd, const void *key, const void *value,
                                   uint64_t flags)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key    = hnc_ptr_to_u64(key);
    attr.value  = hnc_ptr_to_u64(value);
    attr.flags  = flags;
    return (int)hnc_sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
}

static int hnc_bpf_map_delete_elem(int fd, const void *key)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key    = hnc_ptr_to_u64(key);
    return (int)hnc_sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr));
}

static int hnc_bpf_map_get_next_key(int fd, const void *key, void *next_key)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd   = (uint32_t)fd;
    attr.key      = key ? hnc_ptr_to_u64(key) : 0ULL;
    attr.next_key = hnc_ptr_to_u64(next_key);
    int rc = (int)hnc_sys_bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr));
    /* 与上游探测保持一致。两张表的键都是正的 32 位 ifindex。 */
    if (rc < 0 && !key && errno == ENOENT) {
        uint32_t seed = 0;
        attr.key = hnc_ptr_to_u64(&seed);
        rc = (int)hnc_sys_bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr));
    }
    return rc;
}

static int hnc_bpf_obj_get_info_by_fd(int fd, struct bpf_map_info *info, uint32_t *info_len)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    memset(info, 0, sizeof(*info));
    attr.info.bpf_fd   = (uint32_t)fd;
    attr.info.info_len = *info_len;
    attr.info.info     = hnc_ptr_to_u64(info);
    int rc = (int)hnc_sys_bpf(HNC_BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr));
    *info_len = attr.info.info_len;
    return rc;
}

static offload_err_t errno_to_offload(int e)
{
    switch (e) {
    case 0:           return OFFLOAD_OK;
    case ENOSYS:
    case EOPNOTSUPP:
#if defined(ENOTSUP) && ENOTSUP != EOPNOTSUPP
    case ENOTSUP:
#endif
                      return OFFLOAD_ENOTSUP;
    case EPERM:
    case EACCES:      return OFFLOAD_EPERM;
    case ENOENT:      return OFFLOAD_ENOENT;
    case EINVAL:      return OFFLOAD_EINVAL;
    case EAGAIN:
    case EBUSY:       return OFFLOAD_EAGAIN;
    default:          return OFFLOAD_EINTERNAL;
    }
}

/* ══════════════════════════════════════════════════════════
 * Map 路径与常量定义
 * ══════════════════════════════════════════════════════════ */

#define BPF_TETHER_DIR             "/sys/fs/bpf/tethering"
#define BPF_LIMIT_MAP              BPF_TETHER_DIR "/map_offload_tether_limit_map"
#define BPF_STATS_MAP              BPF_TETHER_DIR "/map_offload_tether_stats_map"
#define HNC_BPF_MAX_STATS_VAL_SIZE 256U

typedef struct {
    uint64_t rx_packets;
    uint64_t rx_bytes;
    uint64_t rx_errors;
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t tx_errors;
} tether_stats_t;

_Static_assert(sizeof(tether_stats_t) == 48U, "tether_stats_t must be 48 bytes");

#define BPF_LIMIT_ZERO  ((uint64_t)0ULL)

#define ACTIVE_THRESHOLD_BYTES  (1ULL * 1024 * 1024)
#define ACTIVE_SAMPLE_INTERVAL  5


/* ══════════════════════════════════════════════════════════
 * Adapter 状态 (受 s_lock 互斥保护)
 * ══════════════════════════════════════════════════════════ */

static struct {
    int initialized;

    int fd_limit;

    int      cached_active;
    int64_t  cached_refresh_ts;
    uint64_t cached_delta_bytes;

    /* 仅记录在当前 map 上实际改过的条目。原值 0 本来就不需修改，
     * 因此 original == 0 专指原本不存在、由本进程新建的条目。 */
    struct hnc_quota_entry owned[HNC_QUOTA_MAX];
    uint32_t limit_map_id;
    int disabled_upstream_count;

    int globally_disabled;
} s = {
    .initialized             = 0,
    .fd_limit                = -1,
    .cached_active           = 0,
    .cached_refresh_ts       = 0,
    .cached_delta_bytes      = 0,
    .disabled_upstream_count = 0,
    .globally_disabled       = 0,
};

static pthread_mutex_t s_lock = PTHREAD_MUTEX_INITIALIZER;
#define BPF_LOCK()   pthread_mutex_lock(&s_lock)
#define BPF_UNLOCK() pthread_mutex_unlock(&s_lock)

/* ══════════════════════════════════════════════════════════
 * fd 自愈与集合管理辅助
 * ══════════════════════════════════════════════════════════ */

static int reopen_fd(int *fd, const char *path)
{
    if (*fd >= 0) {
        close(*fd);
        *fd = -1;
    }
    int new_fd = hnc_bpf_obj_get(path);
    if (new_fd < 0) {
        int err = errno;
        fprintf(stderr, "[bpf] obj_get failed: %s (errno=%d %s)\n",
                path, err, strerror(err));
        errno = err;
        return -1;
    }
    *fd = new_fd;
    return 0;
}

/* 钉在原路径上的对象可能已经更换，旧 fd 却仍然有效。每个动作开始时重新
 * 绑定并校验 id，仅在同一轮启动、同一张表内复用恢复记录。 */
static int ensure_limit_fd(void)
{
    if (reopen_fd(&s.fd_limit, BPF_LIMIT_MAP) != 0) return -1;
    struct bpf_map_info info;
    uint32_t len = sizeof(info);
    if (hnc_bpf_obj_get_info_by_fd(s.fd_limit, &info, &len) != 0) goto invalid;
    if (!info.id || info.key_size != sizeof(uint32_t) || info.value_size != sizeof(uint64_t) ||
        (info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH)) {
        errno = EINVAL;
        goto invalid;
    }
    if (!s.initialized || info.id != s.limit_map_id) {
        s.globally_disabled = 0;
        if (hnc_quota_load(info.id, s.owned, &s.disabled_upstream_count) != 0) goto invalid;
        s.limit_map_id = info.id;
    }
    return 0;
invalid:
    {
        int err = errno;
        close(s.fd_limit);
        s.fd_limit = -1;
        errno = err;
        return -1;
    }
}

/* 所有 quota 操作都在 s_lock 内。已是 0 时不重复写，也不认领外部条目。
 * 返回 1 = 实际改写，0 = 已满足，-1 = 操作失败。 */
static int suppress_limit_locked(uint32_t key, bool allow_create)
{
    uint64_t original = 0;
    const uint64_t zero = BPF_LIMIT_ZERO;
    int i = 0;
    while (i < s.disabled_upstream_count && s.owned[i].ifindex != (int)key)
        i++;
    if (key == 0 || key > INT32_MAX) { errno = EINVAL; return -1; }
    int exists = hnc_bpf_map_lookup_elem(s.fd_limit, &key, &original) == 0;
    if (!exists && (errno != ENOENT || !allow_create)) return -1;
    if (exists && original == zero) return 0;
    if (i >= HNC_QUOTA_MAX) { errno = ENOSPC; return -1; }

    char expected[IFNAMSIZ];
    if (!if_indextoname(key, expected)) { errno = EAGAIN; return -1; }
    int old_count = s.disabled_upstream_count;
    struct hnc_quota_entry old = s.owned[i];
    s.owned[i] = (struct hnc_quota_entry){.ifindex = (int32_t)key, .original = original};
    if (i == old_count) s.disabled_upstream_count++;
    int saved = hnc_quota_save(s.limit_map_id, s.owned, s.disabled_upstream_count) == 0;
    if (!saved) goto rollback;
    /* 记录落盘期间系统可能更新了配额，发现变化时本轮放弃。 */
    uint64_t current;
    if (exists) {
        if (hnc_bpf_map_lookup_elem(s.fd_limit, &key, &current) != 0) goto rollback;
        if (current != original) { errno = EAGAIN; goto rollback; }
    }
    /* 日志落盘期间接口可能已重建，按编号、名称和物理角色一起复核。 */
    if (!upstream_is_current((int)key, expected)) { errno = EAGAIN; goto rollback; }
    if (hnc_bpf_map_update_elem(s.fd_limit, &key, &zero,
                                exists ? BPF_EXIST : BPF_NOEXIST) != 0) goto rollback;
    /* 命令已成功而读取失败时不能丢弃恢复记录。 */
    if (hnc_bpf_map_lookup_elem(s.fd_limit, &key, &current) != 0) return -1;
    if (current != zero) { errno = EAGAIN; return -1; }
    return 1;
rollback:
    {
        int err = errno;
        s.disabled_upstream_count = old_count;
        s.owned[i] = old;
        if (saved && hnc_quota_save(s.limit_map_id, s.owned, old_count) != 0) {
            fprintf(stderr, "[bpf] failed to update quota journal on rollback\n");
            return -1;
        }
        errno = err;
        return -1;
    }
}

/* 仅对仍保持 HNC 写入值的自有项撤销。系统删除或改写过的项不再干预；
 * 进程异常退出后只按本轮启动时同一张表的记录恢复。失败项保留供下次重试。 */
static offload_err_t restore_limit_locked(int i)
{
    uint32_t key = (uint32_t)s.owned[i].ifindex;
    uint64_t current = 0;
    if (hnc_bpf_map_lookup_elem(s.fd_limit, &key, &current) != 0) {
        int err = errno;
        if (err == EBADF) s.fd_limit = -1;
        if (err != ENOENT) return errno_to_offload(err);
    } else if (current == BPF_LIMIT_ZERO) {
        uint64_t original = s.owned[i].original;
        int rc = original ? hnc_bpf_map_update_elem(s.fd_limit, &key, &original, BPF_EXIST)
                          : hnc_bpf_map_delete_elem(s.fd_limit, &key);
        if (rc != 0 && errno != ENOENT) {
            int err = errno;
            if (err == EBADF) s.fd_limit = -1;
            return errno_to_offload(err);
        }
        uint64_t after;
        if (hnc_bpf_map_lookup_elem(s.fd_limit, &key, &after) == 0) {
            if (!original || after != original) return OFFLOAD_EAGAIN;
        } else if (errno != ENOENT) {
            return errno_to_offload(errno);
        }
    }
    int last = s.disabled_upstream_count - 1;
    struct hnc_quota_entry old = s.owned[i];
    if (i != last) s.owned[i] = s.owned[last];
    if (hnc_quota_save(s.limit_map_id, s.owned, last) != 0) {
        s.owned[i] = old;
        return errno_to_offload(errno);
    }
    s.disabled_upstream_count = last;
    return OFFLOAD_OK;
}

/* ══════════════════════════════════════════════════════════
 * stats_map 累计读取 (只读不写!)
 * ══════════════════════════════════════════════════════════ */

/* 统计依赖独立于配额控制。只计算同一张表、同一组接口上的有效差值，
 * 避免重建映射、漏读某个键或上游切换被误判为零流量或高吞吐。 */
#define MAX_STATS_KEYS 256
struct stats_sample {
    uint32_t id;
    unsigned count;
    struct { uint32_t key; uint64_t rx, tx; } counters[MAX_STATS_KEYS];
};

static offload_err_t read_counters(int fd, struct stats_sample *sample)
{
    struct bpf_map_info info;
    uint32_t len = sizeof(info);
    if (hnc_bpf_obj_get_info_by_fd(fd, &info, &len) != 0) return errno_to_offload(errno);
    if (!info.id || info.key_size != sizeof(uint32_t) ||
        info.value_size < sizeof(tether_stats_t) || info.value_size > HNC_BPF_MAX_STATS_VAL_SIZE ||
        (info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH))
        return OFFLOAD_EINVAL;
    sample->id = info.id;
    sample->count = 0;
    uint32_t key = 0, next;
    _Alignas(8) unsigned char val[HNC_BPF_MAX_STATS_VAL_SIZE];
    while (hnc_bpf_map_get_next_key(fd, sample->count ? &key : NULL, &next) == 0) {
        if (sample->count == MAX_STATS_KEYS) return OFFLOAD_EAGAIN;
        for (unsigned i = 0; i < sample->count; ++i)
            if (sample->counters[i].key == next) return OFFLOAD_EAGAIN;
        if (hnc_bpf_map_lookup_elem(fd, &next, val) != 0) return errno_to_offload(errno);
        tether_stats_t data;
        memcpy(&data, val, sizeof(data));
        sample->counters[sample->count].key = next;
        sample->counters[sample->count].rx = data.rx_bytes;
        sample->counters[sample->count].tx = data.tx_bytes;
        sample->count++;
        key = next;
    }
    if (errno != ENOENT) return errno_to_offload(errno);
    return sample->count ? OFFLOAD_OK : OFFLOAD_EEMPTY;
}

static offload_err_t sample_counters(struct stats_sample *sample)
{
    int fd = hnc_bpf_obj_get_rdonly_prefer(BPF_STATS_MAP);
    if (fd < 0) return errno_to_offload(errno);
    offload_err_t rc = read_counters(fd, sample);
    close(fd);
    return rc;
}

static offload_err_t measure_delta(uint64_t *out)
{
    struct stats_sample start, end;
    offload_err_t rc = sample_counters(&start);
    if (rc != OFFLOAD_OK) return rc;
    if (offload_sleep_interruptible(ACTIVE_SAMPLE_INTERVAL) != 0) return OFFLOAD_EAGAIN;
    rc = sample_counters(&end);
    if (rc != OFFLOAD_OK) return rc;
    if (start.id != end.id || start.count != end.count) return OFFLOAD_EAGAIN;
    uint64_t total = 0;
    for (unsigned i = 0; i < start.count; ++i) {
        unsigned j = 0;
        while (j < end.count && end.counters[j].key != start.counters[i].key) ++j;
        if (j == end.count || end.counters[j].rx < start.counters[i].rx ||
            end.counters[j].tx < start.counters[i].tx) return OFFLOAD_EAGAIN;
        uint64_t rx = end.counters[j].rx - start.counters[i].rx;
        uint64_t tx = end.counters[j].tx - start.counters[i].tx;
        if (rx > UINT64_MAX - tx || rx + tx > UINT64_MAX - total) return OFFLOAD_EAGAIN;
        total += rx + tx;
    }
    *out = total;
    return OFFLOAD_OK;
}

/* ══════════════════════════════════════════════════════════
 * Adapter 接口实现 (100% 保持 offload_adapter_t 签名契约)
 * ══════════════════════════════════════════════════════════ */

static int bpf_probe(void)
{
    struct stat st;
    if (stat(BPF_LIMIT_MAP, &st) != 0)
        return -1;
    int fd = hnc_bpf_obj_get(BPF_LIMIT_MAP);
    if (fd >= 0) {
        close(fd);
        return 0;
    }
    if (errno == ENOSYS || errno == EOPNOTSUPP ||
#if defined(ENOTSUP) && ENOTSUP != EOPNOTSUPP
        errno == ENOTSUP ||
#endif
        errno == ENOENT) {
        return -1;
    }
    return 0;
}

static offload_err_t bpf_init(void)
{
    offload_err_t ret = OFFLOAD_OK;
    BPF_LOCK();
    if (s.initialized) {
        BPF_UNLOCK();
        return OFFLOAD_OK;
    }

    if (ensure_limit_fd() != 0) {
        ret = errno_to_offload(errno);
        BPF_UNLOCK();
        return ret;
    }
    s.initialized = 1;
    s.cached_active = 0;
    s.cached_refresh_ts = 0;
    s.cached_delta_bytes = 0;
    BPF_UNLOCK();
    return ret;
}

static void bpf_shutdown(void)
{
    BPF_LOCK();
    if (!s.initialized) {
        BPF_UNLOCK();
        return;
    }
    if (s.fd_limit >= 0) { close(s.fd_limit); s.fd_limit = -1; }
    s.initialized = 0;
    BPF_UNLOCK();
}

static offload_err_t bpf_self_check(void)
{
    BPF_LOCK();
    offload_err_t rc = ensure_limit_fd() == 0 ? OFFLOAD_OK : errno_to_offload(errno);
    BPF_UNLOCK();
    return rc;
}

static void bpf_status(offload_status_t *out)
{
    if (out == NULL) return;
    BPF_LOCK();
    memset(out, 0, sizeof(*out));
    out->active            = s.cached_active;
    out->last_refresh_ts   = s.cached_refresh_ts;
    out->last_delta_bytes  = s.cached_delta_bytes;
    out->globally_disabled = s.globally_disabled;

    int n = s.disabled_upstream_count;
    int cap = (int)(sizeof(out->disabled_upstream_ifindex) /
                    sizeof(out->disabled_upstream_ifindex[0]));
    int src_cap = (int)(sizeof(s.owned) / sizeof(s.owned[0]));
    if (n < 0) n = 0;
    if (n > cap) n = cap;
    if (n > src_cap) n = src_cap;
    out->disabled_upstream_count = n;
    for (int i = 0; i < n; i++)
        out->disabled_upstream_ifindex[i] = s.owned[i].ifindex;
    BPF_UNLOCK();
}

static offload_err_t bpf_refresh_active(void)
{
    uint64_t delta = 0;
    offload_err_t rc = measure_delta(&delta);
    BPF_LOCK();
    s.cached_delta_bytes = delta;
    s.cached_active = rc == OFFLOAD_OK && delta >= ACTIVE_THRESHOLD_BYTES;
    if (rc == OFFLOAD_OK) s.cached_refresh_ts = (int64_t)time(NULL);
    BPF_UNLOCK();
    return rc;
}

static offload_err_t bpf_disable_upstream(int ifindex)
{
    if (ifindex <= 0) return OFFLOAD_EINVAL;
    BPF_LOCK();
    int rc = ensure_limit_fd();
    if (rc == 0) rc = suppress_limit_locked((uint32_t)ifindex, true);
    if (rc < 0 && errno == EBADF) {
        s.fd_limit = -1;
        if (ensure_limit_fd() == 0) rc = suppress_limit_locked((uint32_t)ifindex, true);
    }
    offload_err_t ret = rc < 0 ? errno_to_offload(errno) : OFFLOAD_OK;
    BPF_UNLOCK();
    return ret;
}

static offload_err_t bpf_restore_upstream(int ifindex)
{
    if (ifindex <= 0) return OFFLOAD_EINVAL;
    BPF_LOCK();
    offload_err_t ret = OFFLOAD_OK;
    if (s.disabled_upstream_count && ensure_limit_fd() != 0) {
        ret = errno_to_offload(errno);
    } else {
        for (int i = 0; i < s.disabled_upstream_count; i++) {
            if (s.owned[i].ifindex == ifindex) {
                ret = restore_limit_locked(i);
                break;
            }
        }
    }
    BPF_UNLOCK();
    return ret;
}

static offload_err_t bpf_disable_global(void)
{
    BPF_LOCK();
    s.globally_disabled = 0;
    offload_err_t ret = OFFLOAD_OK;
    if (ensure_limit_fd() != 0) { ret = errno_to_offload(errno); goto out; }

    uint32_t key = 0;
    int rc = hnc_bpf_map_get_next_key(s.fd_limit, NULL, &key);
    if (rc != 0 && errno == EBADF) {
        s.fd_limit = -1;
        if (ensure_limit_fd() != 0) { ret = errno_to_offload(errno); goto out; }
        rc = hnc_bpf_map_get_next_key(s.fd_limit, NULL, &key);
    }
    int changed = 0, errs = 0, seen = 0, physical = 0;
    while (rc == 0 && seen < 128) {
        seen++;
        if (upstream_is_current((int)key, NULL)) {
            physical++;
            int result = suppress_limit_locked(key, false);
            if (result < 0) errs++;
            else changed += result;
        }
        uint32_t next_key = 0;
        rc = hnc_bpf_map_get_next_key(s.fd_limit, &key, &next_key);
        key = next_key;
    }
    /* 只有 ENOENT 表示正常结束，遍历中断或超出上限不能伪报成功。 */
    if (rc == 0 || errno != ENOENT) errs++;
    /* 当前表为空并不表示成功，也不能据此写入其他并非热点上游的接口。 */
    s.globally_disabled = physical > 0 && !errs;
    if (errs) ret = OFFLOAD_EINTERNAL;
    else if (!physical) ret = OFFLOAD_EEMPTY;
    fprintf(stderr, "[bpf] disable_global: seen=%d changed=%d errs=%d\n", seen, changed, errs);
out:
    BPF_UNLOCK();
    return ret;
}

static offload_err_t bpf_restore_global(void)
{
    BPF_LOCK();
    offload_err_t ret = OFFLOAD_EEMPTY;
    if (s.disabled_upstream_count && ensure_limit_fd() != 0) {
        ret = errno_to_offload(errno);
    } else {
        /* 倒序处理，成功移除时从末尾补入的失败项留给下一轮。 */
        for (int i = s.disabled_upstream_count - 1; i >= 0; i--) {
            offload_err_t e = restore_limit_locked(i);
            if (ret == OFFLOAD_EEMPTY || e != OFFLOAD_OK) ret = e;
        }
        /* 部分恢复后不再是全局压制，未处理项仍可从自有集合查询。 */
        s.globally_disabled = 0;
    }
    BPF_UNLOCK();
    return ret;
}

/* ══════════════════════════════════════════════════════════
 * Adapter 注册 (与 adapter.c 中 extern offload_adapter_t adapter_bpf 对齐)
 * ══════════════════════════════════════════════════════════ */

offload_adapter_t adapter_bpf = {
    .name             = "bpf",
    .type             = OFFLOAD_QCOM_BPF,
    .granularity      = OFFLOAD_GRAN_PER_UPSTREAM,

    .probe            = bpf_probe,
    .init             = bpf_init,
    .shutdown         = bpf_shutdown,
    .self_check       = bpf_self_check,

    .status           = bpf_status,
    .refresh_active   = bpf_refresh_active,

    .disable_global   = bpf_disable_global,
    .restore_global   = bpf_restore_global,

    .disable_upstream = bpf_disable_upstream,
    .restore_upstream = bpf_restore_upstream,

    .disable_device   = NULL,
    .restore_device   = NULL,
};
