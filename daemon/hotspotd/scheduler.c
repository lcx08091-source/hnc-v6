/* scheduler.c — HNC v5.0 offload 调度核心实现
 *
 * 设计要点见 scheduler.h
 *
 * SPDX-License-Identifier: GPL-2.0
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "scheduler.h"
#include "platform.h"
#include "upstream.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <ctype.h>
#include <fcntl.h>
#include <math.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>

/* v5.0 alpha.3: rules.json 路径 (跟 hotspotd.c 对齐, 不用 include 避免循环) */
#ifndef RULES_JSON_PATH
#define RULES_JSON_PATH "/data/local/hnc/data/rules.json"
#endif
#ifndef HNC_SCHED_SYS_NET
#define HNC_SCHED_SYS_NET "/sys/class/net"
#endif
#ifndef APPS_JSON_PATH
#define APPS_JSON_PATH "/data/local/hnc/data/app_limits.json"
#endif

/* v5.9.0: disable_global 遇空 map (OFFLOAD_EEMPTY) 的快速重试参数。
 * 热点冷启 limit_map 未填充时 disable_global 无 entry 可写 —— 旧行为
 * 返回 OK 假装成功, 最坏 60s(下个 worker 周期)内被限速流量走 offload
 * 旁路。现在 EEMPTY 置 pending, worker 以 5s 短周期重试至多 6 次
 * (≈30s 预算), 之后回落 60s 节奏但每轮仍会重试。 */
#define HNC_SCHED_EEMPTY_FAST_RETRY_SEC 5
#define HNC_SCHED_EEMPTY_FAST_RETRIES   6

/* ══════════════════════════════════════════════════════════
 * 内部状态
 * ══════════════════════════════════════════════════════════ */

static struct {
    int               initialized;

    /* 仅允许在 sched.lock 内从 null 晋级，成功后到 shutdown 前保持不变。 */
    offload_adapter_t *adapter;
    int64_t           adapter_retry_after;

    /* 主调度状态 lock */
    pthread_mutex_t   lock;

    /* 当前已确认的设备策略数与配额操作结果分开记录。 */
    int               limited_count;
    int               hold_restore;
    int64_t           force_deadline;
    int               force_ifindex;
    offload_err_t     last_quota_error;
    const char        *last_quota_op;

    /* 当前主上游 (默认路由的 oif)
     * v5.0 alpha.1: 启动时探测 + 在每次 0→>0 转换时重探一次
     * v5.0 beta:    upstream.c 模块替换 (RTM_NEWROUTE 监听)
     */
    int               primary_upstream_ifindex;
    char              primary_upstream_ifname[HNC_SCHED_IFNAME_LEN];

    /* worker 线程 */
    pthread_t         worker_tid;
    int               worker_started;
    int               worker_should_stop;
    int               worker_refresh_requested;
    int64_t           worker_last_refresh_ts;
    /* refresh 完成计数 (单调递增, 测试与前端可用于"refresh 是否真的发生"
     * 的判断, 不依赖 wall clock 秒精度) */
    int64_t           worker_refresh_count;
    offload_err_t     last_sample_error;

    /* v5.9.0: EEMPTY 快速重试状态 (sched.lock 保护, 见文件头 define 注释) */
    int               eempty_retry_pending;
    int               eempty_fast_credits;

    /* C035: 跟踪 OFFLOAD_DISABLE_GLOBAL 全局压制态, 防末台单设备解限时误写回 U64_MAX */
    int               force_global_disabled;

    pthread_mutex_t   worker_lock;
    pthread_cond_t    worker_cond;
} sched = {
    .initialized              = 0,
    .adapter                  = NULL,
    .limited_count            = 0,
    .primary_upstream_ifindex = 0,
    .primary_upstream_ifname  = {0},
    .worker_started           = 0,
    .worker_should_stop       = 0,
    .worker_refresh_requested = 0,
    .worker_last_refresh_ts   = 0,
    .worker_refresh_count     = 0,
    .eempty_retry_pending     = 0,
    .eempty_fast_credits      = 0,
    .force_global_disabled    = 0,
};

/* 控制文件必须是有界普通文件，拒绝管道、链接、短读和嵌入的 NUL。 */
static int control_text(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st;
    int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 &&
             (uint64_t)st.st_size < cap && read(fd, buf, cap) == st.st_size &&
             !memchr(buf, 0, (size_t)st.st_size);
    if (ok) buf[st.st_size] = '\0';
    close(fd);
    return ok;
}

static const char *runtime_root(void)
{
    const char *root = getenv("HNC_DIR");
    return root && *root ? root : "/data/local/hnc";
}

/* 旧 fallback 只能用于防止最后一条通知提前解限。它不授权新写入。 */
static int guard_holds_restore(void)
{
    char path[512], buf[512], *tail = NULL;
    int n = snprintf(path, sizeof(path), "%s/run/offload_guard.state", runtime_root());
    if (n <= 0 || (size_t)n >= sizeof(path)) return 1;
    if (!control_text(path, buf, sizeof(buf))) return access(path, F_OK) == 0 || errno != ENOENT;
    for (char *line = strtok_r(buf, "\r\n", &tail); line; line = strtok_r(NULL, "\r\n", &tail))
        if (!strcmp(line, "fallback=1")) return 1;
    return 0;
}

/* ══════════════════════════════════════════════════════════
 * 内部小工具: mac 规范化 + 集合操作
 * ══════════════════════════════════════════════════════════ */

/* 规范化 mac: 小写, 严格 17 字符 "aa:bb:cc:dd:ee:ff"
 * 输入非法 (长度不对, 含非 hex/colon) → 返 -1
 * 输出始终 NUL-terminated
 */
static int normalize_mac(const char *in, char *out)
{
    if (in == NULL) return -1;
    for (int i = 0; i < 17; i++) {
        char c = in[i];
        if (c == '\0') return -1;
        if (i % 3 == 2) {
            if (c != ':') return -1;
            out[i] = ':';
        } else {
            if (!isxdigit((unsigned char)c)) return -1;
            out[i] = (char)tolower((unsigned char)c);
        }
    }
    out[17] = '\0';
    if (in[17] != '\0' && in[17] != '\n' && in[17] != ' ') return -1;
    return 0;
}

/* 精确判断 JSON block 内的布尔字段是否为 true。
 * 避免旧逻辑 `strstr(block, "true")` 把 delay_enabled:true 误判为 limit_enabled:true。
 * block 必须是临时 NUL-terminated 的对象片段。
 */
static int json_bool_true_in_block(const char *block, const char *key)
{
    if (block == NULL || key == NULL) return 0;

    char needle[96];
    snprintf(needle, sizeof(needle), "\"%s\"", key);

    const char *p = block;
    while ((p = strstr(p, needle)) != NULL) {
        const char *q = p + strlen(needle);
        while (*q && isspace((unsigned char)*q)) q++;
        if (*q != ':') { p = q; continue; }
        q++;
        while (*q && isspace((unsigned char)*q)) q++;
        if (strncmp(q, "true", 4) == 0) {
            char end = q[4];
            if (end == '\0' || end == ',' || end == '}' || isspace((unsigned char)end))
                return 1;
        }
        p = q;
    }
    return 0;
}

/* OFFLOAD_NOTIFY_LIMIT 是已落盘策略的变更提示，不是可以跨重启重放的写授权。
 * IPC 与 worker 通过 inode/时间戳复用一份有界结果；写前重验代次。文件损坏、
 * 不可读或在解析中途被替换时，不沿用旧的允许状态。 */
#define HNC_RULES_MAX_BYTES (4U * 1024U * 1024U)
#define HNC_APPS_MAX_BYTES (1024U * 1024U)

enum guard_mode { GUARD_AUTO, GUARD_OFF, GUARD_ON };
enum hotspot_state { AP_OFF, AP_ACTIVE, AP_NO_CLIENTS };
struct policy_files {
    struct stat rules, apps;
};
struct policy {
    struct policy_files files;
    enum guard_mode mode;
    int count;
    int required;
    char mac[HNC_SCHED_MAX_LIMITED_DEVICES][18];
    unsigned char priority[HNC_SCHED_MAX_LIMITED_DEVICES];
};

static int policy_find(const struct policy *p, const char *mac)
{
    for (int i = 0; i < p->count; ++i)
        if (strcmp(p->mac[i], mac) == 0) return i;
    return -1;
}

static int policy_add(struct policy *p, const char *mac, int required)
{
    int i = policy_find(p, mac);
    if (i < 0) {
        if (p->count == HNC_SCHED_MAX_LIMITED_DEVICES) return -1;
        i = p->count++;
        memcpy(p->mac[i], mac, 18);
    }
    if (required && !p->priority[i]) {
        p->priority[i] = 1;
        p->required++;
    }
    return 0;
}

static int policy_count(const struct policy *p, enum hotspot_state ap)
{
    if (p->mode == GUARD_OFF || ap == AP_OFF) return 0;
    return ap == AP_NO_CLIENTS && p->mode == GUARD_AUTO ? p->required : p->count;
}

/* 校验整个 JSON，只解释根对象、devices 下的直接属性与应用列表。
 * 不把昵称、备份或插件子对象中的同名字段当成当前授权。 */
static const char *ws(const char *p)
{
    return p + strspn(p, " \t\r\n");
}

static const char *string_end(const char *p)
{
    if (*p++ != '"') return NULL;
    while (*p) {
        if (*p == '"') return p + 1;
        if ((unsigned char)*p < 32) return NULL;
        if (*p++ != '\\') continue;
        if (!*p) return NULL;
        if (*p == 'u') {
            ++p;
            for (int i = 0; i < 4; ++i)
                if (!isxdigit((unsigned char)*p++)) return NULL;
        } else if (!strchr("\"\\/bfnrt", *p++)) return NULL;
    }
    return NULL;
}

static const char *scalar_end(const char *p)
{
    if (*p == '"') return string_end(p);
    if (!strncmp(p, "null", 4) || !strncmp(p, "true", 4)) return p + 4;
    if (!strncmp(p, "false", 5)) return p + 5;
    if (*p == '-') p++;
    if (!isdigit((unsigned char)*p)) return NULL;
    if (*p == '0') p++;
    else while (isdigit((unsigned char)*p)) p++;
    if (*p == '.') {
        p++;
        if (!isdigit((unsigned char)*p)) return NULL;
        while (isdigit((unsigned char)*p)) p++;
    }
    if (*p == 'e' || *p == 'E') {
        p++;
        if (*p == '-' || *p == '+') p++;
        if (!isdigit((unsigned char)*p)) return NULL;
        while (isdigit((unsigned char)*p)) p++;
    }
    return p;
}

static int read_mac_token(const char *s, char mac[18], int legacy_app)
{
    if (*s != '"' || s[18] != '"') return -1;
    char raw[18];
    memcpy(raw, s + 1, 17);
    raw[17] = 0;
    if (legacy_app)
        for (int i = 2; i < 17; i += 3) if (raw[i] == '-') raw[i] = ':';
    return normalize_mac(raw, mac);
}

enum policy_scope { IGNORE, RULES, DEVICES, DEVICE, BLOCKED, APPS, ITEMS, ITEM };
enum policy_key {
    MODE, DEV, BLACKLIST, LIMIT, LIMIT_PENDING, DELAY, DELAY_PENDING, SQM, APP_QOS,
    DOWN, UP, RTT, JITTER, LOSS, MARK, VERSION, LIST, MAC, APP_ID, OTHER
};
static enum policy_key policy_key(enum policy_scope scope, const char *s, size_t len)
{
    static const struct { enum policy_scope scope; enum policy_key key; const char *name; } keys[] = {
        {RULES, MODE, "clsact_bpf_mode"}, {RULES, DEV, "devices"}, {RULES, BLACKLIST, "blacklist"},
        {DEVICE, MARK, "mark_id"}, {DEVICE, LIMIT, "limit_enabled"}, {DEVICE, LIMIT_PENDING, "limit_pending_sync"},
        {DEVICE, DELAY, "delay_enabled"}, {DEVICE, DELAY_PENDING, "delay_pending_sync"},
        {DEVICE, SQM, "sqm_enabled"}, {DEVICE, APP_QOS, "app_qos"},
        {DEVICE, DOWN, "down_mbps"}, {DEVICE, UP, "up_mbps"}, {DEVICE, RTT, "delay_ms"},
        {DEVICE, JITTER, "jitter_ms"}, {DEVICE, LOSS, "loss_pct"},
        {APPS, VERSION, "version"}, {APPS, LIST, "items"}, {ITEM, MAC, "mac"},
        {ITEM, APP_ID, "app_id"}, {ITEM, DOWN, "down_mbps"}
    };
    for (size_t i = 0; i < sizeof(keys)/sizeof(*keys); i++) {
        if (keys[i].scope != scope || strlen(keys[i].name) != len) continue;
        if ((scope == APPS || scope == ITEM) ? !strncasecmp(s, keys[i].name, len)
                                            : !memcmp(s, keys[i].name, len)) return keys[i].key;
    }
    return OTHER;
}

/* 与 tc_restore_plan.sh 的旧式布尔值和速率边界保持一致。 */
static int policy_flag(const char *p, size_t n)
{
    if (*p == '"') { p++; n -= 2; }
    if ((n == 1 && *p == '1') || (n == 2 && !memcmp(p, "on", n)) ||
        (n == 3 && !memcmp(p, "yes", n)) || (n == 4 && !memcmp(p, "true", n))) return 1;
    if ((n == 1 && *p == '0') || (n == 2 && !memcmp(p, "no", n)) ||
        (n == 3 && !memcmp(p, "off", n)) || (n == 5 && !memcmp(p, "false", n))) return 0;
    return -1;
}

static int policy_amount(const char *p, const char *end, enum policy_scope scope, enum policy_key key)
{
    if (scope == DEVICE) {
        if (*p == '"') { p++; end--; }
        if (end - p > 32) return -1;
        const char *q = p + strspn(p, "0123456789");
        if (q == p) return -1;
        if (*q == '.' && key != RTT && key != JITTER) {
            q++;
            if (q == end) return -1;
            q += strspn(q, "0123456789");
        }
        if (q != end) return -1;
    }
    if (!isdigit((unsigned char)*p)) return -1;
    char *stop;
    double v = strtod(p, &stop);
    if (stop != end || !isfinite(v) || v < 0) return -1;
    double max = scope == ITEM || key == RTT ? 10000 :
                 key == JITTER ? 5000 : key == LOSS ? 100 : 10485.76;
    if (v > max) return -1;
    if (scope == DEVICE && (key == DOWN || key == UP) && v > 0) {
        double kbit = v * 1000;
        int rounded = (int)(kbit + 0.5);
        if (rounded < 64 || fabs(kbit - rounded) > 0.000001) return -1;
    }
    return v > 0;
}

/* 与 guard 相同，拒绝同一个设备（含大小写别名）或同一应用的两份
 * 配置。仅解析期间保留键的引用，排序后即释放，缓存不持有 JSON 指针。 */
struct owner_key { char mac[18]; const char *app; size_t len; };
struct owner_keys { struct owner_key *rows; size_t count, cap; unsigned char slots[100]; };
static int add_owner(struct owner_keys *keys, const char *mac, const char *app, size_t len)
{
    if (keys->count == keys->cap) {
        /* 一项至少包含一个 MAC 地址，容量由输入大小上限约束。 */
        size_t cap = keys->cap ? keys->cap * 2 : 16;
        if (cap > HNC_RULES_MAX_BYTES / 16) return 0;
        struct owner_key *rows = realloc(keys->rows, cap * sizeof(*rows));
        if (!rows) return 0;
        keys->rows = rows;
        keys->cap = cap;
    }
    struct owner_key *row = &keys->rows[keys->count++];
    memcpy(row->mac, mac, 18);
    row->app = app;
    row->len = len;
    return 1;
}

static int owner_compare(const void *lhs, const void *rhs)
{
    const struct owner_key *a = lhs, *b = rhs;
    int cmp = strcmp(a->mac, b->mac);
    if (cmp) return cmp;
    if (a->len != b->len) return a->len > b->len ? 1 : -1;
    return a->len ? memcmp(a->app, b->app, a->len) : 0;
}

#define BIT_OF(key) (1U << (key))
static const char *policy_value(const char *p, enum policy_scope scope, int depth,
                                struct policy *out, const char *owner, struct owner_keys *keys)
{
    if (depth > 32) return NULL;
    const int array = *p == '[';
    if (scope == IGNORE && !array && *p != '{') return scalar_end(p);
    if (scope == ITEMS && !strncmp(p, "null", 4)) return p + 4;
    if (scope != IGNORE && array != (scope == BLOCKED || scope == ITEMS)) return NULL;
    if (!array && *p != '{') return NULL;
    char end = array ? ']' : '}';
    unsigned seen = 0, active = 0;
    const char *app = NULL;
    size_t app_len = 0;
    char mac[18] = {0};
    p = ws(p + 1);
    while (*p != end) {
        enum policy_scope child = IGNORE;
        enum policy_key key = OTHER;
        if (!array) {
            const char *q = string_end(p);
            if (!q) return NULL;
            size_t n = (size_t)(q - p - 2);
            if (scope != IGNORE && memchr(p + 1, '\\', n)) return NULL;
            if (scope == DEVICES) {
                if (n != 17 || read_mac_token(p, mac, 0) != 0) return NULL;
                child = DEVICE;
            } else if (scope != IGNORE) {
                key = policy_key(scope, p + 1, n);
                if (key != OTHER) {
                    if (seen & BIT_OF(key)) return NULL;
                    seen |= BIT_OF(key);
                }
            }
            p = ws(q);
            if (*p != ':') return NULL;
            p = ws(p + 1);
        }
        if (scope == ITEMS) child = ITEM;
        if (key == DEV) child = DEVICES;
        if (key == BLACKLIST) child = BLOCKED;
        if (key == LIST) child = ITEMS;
        const char *q = policy_value(p, child, depth + 1, out, mac, keys);
        if (!q) return NULL;
        size_t n = (size_t)(q - p);
        if (scope == BLOCKED || key == MAC) {
            if (n != 19 || read_mac_token(p, mac, key == MAC) != 0) return NULL;
            if (scope == BLOCKED && policy_add(out, mac, 1) != 0) return NULL;
        } else if (key == MODE) {
            if (!strncmp(p, "\"off\"", 5)) out->mode = GUARD_OFF;
            else if (!strncmp(p, "\"on\"", 4)) out->mode = GUARD_ON;
            else if (strncmp(p, "\"auto\"", 6)) return NULL;
        } else if (key >= LIMIT && key <= APP_QOS) {
            int v = policy_flag(p, n);
            if (v < 0) return NULL;
            if (v) active |= BIT_OF(key);
        } else if (key >= DOWN && key <= LOSS) {
            int v = policy_amount(p, q, scope, key);
            if (v < 0) return NULL;
            if (v) active |= BIT_OF(key);
        } else if (key == MARK) {
            const char *value = p;
            if (*value == '"') { ++value; n -= 2; }
            if (n > 2 || (n == 2 && value[0] == '0')) return NULL;
            int slot = 0;
            for (size_t i = 0; i < n; i++) {
                if (!isdigit((unsigned char)value[i])) return NULL;
                slot = slot * 10 + value[i] - '0';
            }
            if (slot) {
                if (keys->slots[slot]++) return NULL;
                active |= BIT_OF(MARK);
            }
        } else if (key == VERSION) {
            if (n != 1 || (*p != '0' && *p != '1')) return NULL;
        } else if (key == APP_ID) {
            if (*p != '"' || n < 3 || n > 66) return NULL;
            app = p + 1;
            app_len = n - 2;
            size_t start = !strncmp(p + 1, "user:", 5) ? 6 : 1;
            if (start >= n - 1) return NULL;
            for (size_t i = start; i < n - 1; i++)
                if (!isalnum((unsigned char)p[i]) && !strchr("_.-", p[i])) return NULL;
        }
        p = ws(q);
        if (*p == end) break;
        if (*p != ',') return NULL;
        p = ws(p + 1);
        if (*p == end) return NULL;
    }
    if (scope == DEVICE) {
        if (!add_owner(keys, owner, NULL, 0)) return NULL;
        unsigned rates = BIT_OF(DOWN) | BIT_OF(UP);
        unsigned delay = BIT_OF(RTT) | BIT_OF(JITTER) | BIT_OF(LOSS);
        /* 早期版本未保存 enabled。有效槽位与非零数值是必需条件，
         * 显式关闭和未提交策略优先于历史速率。 */
        int limit_on = (!(seen & BIT_OF(LIMIT)) || (active & BIT_OF(LIMIT))) &&
                       !(active & BIT_OF(LIMIT_PENDING)) && (active & rates);
        int delay_on = (!(seen & BIT_OF(DELAY)) || (active & BIT_OF(DELAY))) &&
                       !(active & BIT_OF(DELAY_PENDING)) && (active & delay);
        if ((active & BIT_OF(MARK)) && (limit_on || delay_on || (active & (BIT_OF(SQM) | BIT_OF(APP_QOS)))) &&
            policy_add(out, owner, 0) != 0) return NULL;
    } else if (scope == ITEM) {
        if (!mac[0] || !app || !add_owner(keys, mac, app, app_len)) return NULL;
        if ((active & BIT_OF(DOWN)) && policy_add(out, mac, 1) != 0) return NULL;
    }
    return p + 1;
}
#undef BIT_OF

static int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static int same_files(const struct policy_files *a, const struct policy_files *b)
{
    return same_file(&a->rules, &b->rules) && same_file(&a->apps, &b->apps);
}
static int file_stamp(const char *path, struct stat *st, int optional, off_t max)
{
    if (lstat(path, st) == 0)
        return S_ISREG(st->st_mode) && st->st_size > 0 && st->st_size <= max;
    if (!optional || errno != ENOENT) return 0;
    memset(st, 0, sizeof(*st));
    return 1;
}
static int policy_files(struct policy_files *files)
{
    return file_stamp(RULES_JSON_PATH, &files->rules, 0, HNC_RULES_MAX_BYTES) &&
           file_stamp(APPS_JSON_PATH, &files->apps, 1, HNC_APPS_MAX_BYTES);
}

static int read_policy_doc(const char *path, const struct stat *st, enum policy_scope scope,
                           struct policy *out)
{
    if (!st->st_size) return 1; /* optional app_limits.json */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return 0;
    struct stat current;
    size_t n = (size_t)st->st_size;
    int ok = fstat(fd, &current) == 0 && same_file(&current, st);
    char *buf = ok ? malloc(n + 1) : NULL;
    if (!buf || read(fd, buf, n) != (ssize_t)n || memchr(buf, 0, n)) ok = 0;
    close(fd);
    if (ok) {
        buf[n] = '\0';
        struct owner_keys keys = {0};
        const char *p = policy_value(ws(buf), scope, 0, out, NULL, &keys);
        ok = p && !*ws(p);
        if (ok && keys.count > 1) {
            qsort(keys.rows, keys.count, sizeof(*keys.rows), owner_compare);
            for (size_t i = 1; i < keys.count; ++i)
                if (!owner_compare(&keys.rows[i-1], &keys.rows[i])) { ok = 0; break; }
        }
        free(keys.rows);
    }
    free(buf);
    return ok;
}

static int policy_current(const struct policy *p)
{
    struct policy_files now;
    return policy_files(&now) && same_files(&p->files, &now);
}

static int load_policy(struct policy *out)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static struct policy cached;
    struct policy_files files;
    if (!policy_files(&files)) return 0;
    pthread_mutex_lock(&lock);
    int ok = 1;
    if (same_files(&files, &cached.files)) {
        *out = cached;
    } else {
        memset(out, 0, sizeof(*out));
        out->files = files;
        ok = read_policy_doc(RULES_JSON_PATH, &files.rules, RULES, out) &&
             read_policy_doc(APPS_JSON_PATH, &files.apps, APPS, out) && policy_current(out);
        if (ok) cached = *out;
    }
    pthread_mutex_unlock(&lock);
    return ok;
}

/* ══════════════════════════════════════════════════════════
 * 上游探测 (alpha.2: 改用 upstream.c 三层 fallback)
 *
 * alpha.1 用 /proc/net/route main table default route, 在 ColorOS 策略路由下
 * 失败 (default 在 per-iface table). alpha.2 改走 upstream_detect_primary:
 *   Tier 1: ip route get 8.8.8.8 (策略路由感知, 最可靠)
 *   Tier 2: /proc/net/route 启发式扫描 (rmnet/wwan/eth 前缀)
 *   Tier 3: (留 alpha.3) BPF upstream4_map 反查
 * ══════════════════════════════════════════════════════════ */

/* v5.9.0: 原 refresh_primary_upstream_locked 拆为 probe(锁外) + apply(锁内)。
 *
 * 为什么必须拆: 探测链 Tier3/4 是纯 bpf syscall(<1ms), 但 Tier1 是外部
 * `ip route get`(现带 500ms 超时, 曾经无超时)。旧实现持 sched.lock 探测,
 * 主线程的 OFFLOAD_NOTIFY_LIMIT 和 OFFLOAD_STATUS 共用这把锁。
 * init、worker、notify 均锁外探测，锁内提交。 */

/* 纯探测。禁止持 sched.lock 调用。成功返 0, idx/name 填充有效值。 */
static int probe_primary_upstream(int *idx, char *name, size_t name_sz)
{
    return upstream_detect_primary(idx, name, name_sz);
}

/* 只做赋值与日志。调用方需持 sched.lock。
 * probe_rc != 0 时沿用 alpha.2 的"瞬态不清缓存"语义。 */
static void apply_primary_upstream_locked(int probe_rc, int idx, const char *name)
{
    if (probe_rc == 0) {
        if (idx != sched.primary_upstream_ifindex ||
            strcmp(name, sched.primary_upstream_ifname) != 0) {
            fprintf(stderr, "[sched] primary upstream: %s (ifindex=%d)\n", name, idx);
        }
        sched.primary_upstream_ifindex = idx;
        snprintf(sched.primary_upstream_ifname,
                 sizeof(sched.primary_upstream_ifname), "%s", name);
    } else {
        fprintf(stderr, "[sched] primary upstream not found (all tiers failed)\n");
        /* 注: alpha.2 不再清零 cached 值 — 如果上次探到过, 保留它.
         * 网络切换瞬态 (uplink 短暂下线) 不应该清空 scheduler 认知, 否则
         * 下次 disable_upstream 会写到 ifindex=0, 毫无意义. */
        if (sched.primary_upstream_ifindex == 0) {
            sched.primary_upstream_ifname[0] = '\0';
        }
    }
}

/* ══════════════════════════════════════════════════════════
 * Adapter 触发 helper
 *
 * 根据 adapter granularity 选合适操作:
 *   PER_UPSTREAM → disable_upstream(primary_upstream)
 *   GLOBAL       → disable_global
 *   NONE         → no-op
 *
 * 调用方需持 sched.lock (读 primary_upstream)
 * adapter 调用本身不需 lock (adapter 内部自管)
 * ══════════════════════════════════════════════════════════ */

static int quota_recovery_pending(void);
/* 仅由本轮 guard 的主动命令建立全局意图。旧 fallback、旧进程的
 * 配额日志均只能证明可能需要归还，不能用来授权新的全局写入。 */
static struct policy_files forced_files, restored_files;
static int restore_ifindex;
static enum hotspot_state restore_ap;
/* 部分全局策略仅由 shell 解析。重试只能沿用同一次请求的文件代次，
 * 不重复解析整个快照。不存在和无法读取也必须区分。 */
static const char *const guard_inputs[] = {
    "data/app_limits.flat", "data/conn_blocks.json", "data/encdns.json",
    "run/conn_blocks.flat", "run/conn_blocks.dns"
};
#define GUARD_INPUTS (sizeof(guard_inputs) / sizeof(*guard_inputs))
struct guard_files { struct stat input[GUARD_INPUTS]; };
static struct guard_files forced_guard;

static int guard_generation(struct guard_files *save, const struct guard_files *expected)
{
    for (size_t i = 0; i < GUARD_INPUTS; ++i) {
        char path[512];
        struct stat st;
        int n = snprintf(path, sizeof(path), "%s/%s", runtime_root(), guard_inputs[i]);
        if (n <= 0 || (size_t)n >= sizeof(path)) return 0;
        if (lstat(path, &st) != 0) {
            if (errno != ENOENT) return 0;
            memset(&st, 0, sizeof(st));
        } else if (!S_ISREG(st.st_mode)) return 0;
        if (expected && !same_file(&st, &expected->input[i])) return 0;
        if (save) save->input[i] = st;
    }
    return 1;
}

static int64_t now_mono(void)
{
    struct timespec t;
    return clock_gettime(CLOCK_MONOTONIC, &t) == 0 ? (int64_t)t.tv_sec : 0;
}

static void cancel_suppression_locked(void)
{
    sched.force_global_disabled = 0;
    sched.limited_count = 0;
    sched.eempty_retry_pending = 0;
    sched.eempty_fast_credits = 0;
}

static offload_err_t trigger_adapter_disable_locked(int global, int known_upstream)
{
    offload_adapter_t *a = sched.adapter;
    offload_err_t e = OFFLOAD_ENOTSUP;
    int primary = !global && a->granularity == OFFLOAD_GRAN_PER_UPSTREAM;
    if (primary) {
        /* 失败探测保留上一次名称仅供诊断，不能把新写入定向到旧接口。
         * 全局降级由 guard 在独立验证整套策略后显式触发。 */
        if (!known_upstream || sched.primary_upstream_ifindex <= 0) e = OFFLOAD_EAGAIN;
        else if (a->disable_upstream) e = a->disable_upstream(sched.primary_upstream_ifindex);
    } else if (a->disable_global) {
        e = a->disable_global();
    }
    sched.last_quota_op = primary ? "disable_primary" : "disable_global";
    sched.last_quota_error = e;
    if (e == OFFLOAD_EEMPTY && !sched.eempty_retry_pending)
        sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
    sched.eempty_retry_pending = e == OFFLOAD_EEMPTY;
    if (e != OFFLOAD_OK && e != OFFLOAD_ENOTSUP && e != OFFLOAD_EEMPTY)
        fprintf(stderr, "[sched] %s: %s\n", sched.last_quota_op, offload_err_str(e));
    return e;
}

static offload_err_t trigger_adapter_restore_locked(void)
{
    offload_adapter_t *a = sched.adapter;
    offload_err_t e = OFFLOAD_ENOTSUP;
    sched.eempty_retry_pending = 0;
    sched.eempty_fast_credits = 0;
    /* 恢复所有本模块持有的旧上游。只有当前值仍为本模块写入值时才归还。 */
    if (a->restore_global) e = a->restore_global();
    else if (a->restore_upstream && sched.primary_upstream_ifindex > 0)
        e = a->restore_upstream(sched.primary_upstream_ifindex);
    if ((e == OFFLOAD_OK || e == OFFLOAD_EEMPTY) && quota_recovery_pending()) e = OFFLOAD_EAGAIN;
    sched.last_quota_op = "restore";
    sched.last_quota_error = e;
    if (e != OFFLOAD_OK && e != OFFLOAD_EEMPTY)
        fprintf(stderr, "[sched] restore: %s\n", offload_err_str(e));
    return e;
}

/* ══════════════════════════════════════════════════════════
 * Worker 线程
 *
 * 等待 worker_cond, 任一条件唤醒:
 *   1) worker_should_stop=1 → 退出
 *   2) worker_refresh_requested=1 → 立即跑 refresh_active
 *   3) timedwait 60s 超时 → 周期 refresh
 *
 * refresh_active 阻塞 5s (sleep), 期间 worker_lock 释放,
 * 主线程仍可 request_refresh / shutdown (会在下次循环检测到)
 * ══════════════════════════════════════════════════════════ */

/* Compute CLOCK_MONOTONIC deadline safely on both 64-bit arm64 and 32-bit
 * armv7a (where time_t and long are 32-bit signed): promote seconds/milliseconds
 * to int64_t before multiplication/addition and clamp to INT32_MAX when
 * sizeof(time_t) == 4 to eliminate 32-bit signed overflow UB. */
static void monotonic_deadline_after_sec(struct timespec *ts, int wait_sec)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
    if (wait_sec <= 0)
        return;

    int64_t wait_ms  = (int64_t)wait_sec * 1000LL;
    int64_t base_ns  = (int64_t)ts->tv_nsec + (wait_ms % 1000LL) * 1000000LL;
    int64_t add_sec  = (wait_ms / 1000LL) + (base_ns / 1000000000LL);
    int64_t final_ns = base_ns % 1000000000LL;
    int64_t target_s = (int64_t)ts->tv_sec + add_sec;

    if (sizeof(time_t) <= 4U && target_s > (int64_t)INT32_MAX)
        target_s = (int64_t)INT32_MAX;

    ts->tv_sec  = (time_t)target_s;
    ts->tv_nsec = (long)final_ns;
}

static int scheduler_sleep_interruptible(int sec)
{
    if (sec <= 0) return 0;
    struct timespec ts;
    monotonic_deadline_after_sec(&ts, sec);
    pthread_mutex_lock(&sched.worker_lock);
    while (!sched.worker_should_stop) {
        int rc = pthread_cond_timedwait(&sched.worker_cond, &sched.worker_lock, &ts);
        if (rc == ETIMEDOUT) break;
    }
    int stopped = sched.worker_should_stop;
    pthread_mutex_unlock(&sched.worker_lock);
    return stopped ? -1 : 0;
}


/* 启动时 service 可能尚未写 hnc_state，此时交给看门狗在 ACTIVE 后唤醒。
 * 只信当前接口的新鲜零客户端快照；设备表先更新时不能错过首台设备。 */
/* ifindex 是本次执行的热点设备代次。第一次调用传入 0，探测后复核同一代。 */
static enum hotspot_state hotspot_state(int *ifindex)
{
    const char *root = runtime_root();
    char path[512], state[64], buf[1024];
    if (strlen(root) + 48 >= sizeof(path)) return AP_OFF;
    struct stat st;
    snprintf(path, sizeof(path), "%s/data/hnc.paused", root);
    if (lstat(path, &st) == 0 || errno != ENOENT) return AP_OFF;
    snprintf(path, sizeof(path), "%s/data/.hnc-restore-v1/pending", root);
    if (lstat(path, &st) == 0 || errno != ENOENT) return AP_OFF;
    snprintf(path, sizeof(path), "%s/run/hnc_state", root);
    if (!control_text(path, state, sizeof(state)) || strncmp(state, "ACTIVE:", 7) != 0) return AP_OFF;
    size_t line = strcspn(state, "\r\n");
    if (state[line + strspn(state + line, "\r\n")]) return AP_OFF;
    state[line] = '\0';
    const char *ifc = state + 7;
    if (!*ifc || strlen(ifc) >= IFNAMSIZ || !strcmp(ifc, ".") || !strcmp(ifc, "..") ||
        !strcmp(ifc, "lo") || !strcmp(ifc, "ifb0") || ifc[0] == '-') return AP_OFF;
    for (const char *q = ifc; *q; q++)
        if (!isalnum((unsigned char)*q) && !strchr("_.:-", *q)) return AP_OFF;
    snprintf(path, sizeof(path), HNC_SCHED_SYS_NET "/%s/ifindex", ifc);
    /* sysfs 显示文件长度为页大小，不能用 st_size 代替实际返回长度。 */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return AP_OFF;
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? read(fd, buf, 16) : -1;
    close(fd);
    if (n <= 0 || n > 11 || buf[0] < '1' || buf[0] > '9') return AP_OFF;
    if (buf[n - 1] == '\n') n--;
    int64_t idx = 0;
    for (ssize_t i = 0; i < n; i++) {
        if (buf[i] < '0' || buf[i] > '9') return AP_OFF;
        idx = idx * 10 + buf[i] - '0';
    }
    if (idx > INT32_MAX || (*ifindex && idx != *ifindex)) return AP_OFF;
    *ifindex = (int)idx;

    snprintf(path, sizeof(path), "%s/run/devices.flat", root);
    if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) return AP_ACTIVE;
    snprintf(path, sizeof(path), "%s/run/activity.json", root);
    if (!control_text(path, buf, sizeof(buf))) return AP_ACTIVE;
    char match[96];
    snprintf(match, sizeof(match), "\"hotspot_iface\":\"%s\"", ifc);
    long long ts = 0;
    long long now = (long long)time(NULL);
    if (sscanf(buf, "{\"ts\":%lld", &ts) == 1 && ts > 0 &&
        ts >= now - 120 && ts <= now + 60 &&
        strstr(buf, match) && strstr(buf, "\"level\":\"no_clients\"") &&
        (strstr(buf, "\"clients_online\":0,") || strstr(buf, "\"clients_online\":0}")) &&
        json_bool_true_in_block(buf, "hotspot_active"))
        return AP_NO_CLIENTS;
    return AP_ACTIVE;
}

/* 只做本地内核能力探测，不执行外部命令。初始化与冷启补探使用相同的
 * schema 检查，失败时关闭已打开的资源，避免留下半初始化的适配器。 */
static offload_adapter_t *select_ready_adapter(void)
{
    extern offload_adapter_t adapter_null;
    offload_adapter_t *a = offload_select_adapter();
    if (!a) return NULL;
    offload_err_t e = a->init();
    if (e == OFFLOAD_OK && a->self_check) e = a->self_check();
    if (e == OFFLOAD_OK) return a;
    fprintf(stderr, "[sched] adapter %s unavailable: %s, falling back to null\n",
            a->name, offload_err_str(e));
    if (a->shutdown) a->shutdown();
    offload_set_active_adapter(&adapter_null);
    adapter_null.init();
    return &adapter_null;
}

/* 只在热点已开启时按需重选。首个事件可立即重试，同一轮大量设备通知
 * 或路由变更只触发一次探测。单调时钟避免校时后永久跳过。 */
static int promote_adapter_locked(void)
{
    if (sched.adapter->granularity != OFFLOAD_GRAN_NONE) return 0;
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 ||
        (int64_t)ts.tv_sec < sched.adapter_retry_after) return 0;
    sched.adapter_retry_after = (int64_t)ts.tv_sec + 30;
    offload_adapter_t *next = select_ready_adapter();
    if (!next || next->granularity == OFFLOAD_GRAN_NONE) return 0;
    sched.adapter = next;
    return 1;
}

static void *worker_main(void *arg)
{
    (void)arg;
    fprintf(stderr, "[sched] worker started (refresh interval %ds)\n",
            HNC_SCHED_REFRESH_INTERVAL_SEC);

    /* v5.9.0: EEMPTY 快速重试时缩短下一轮等待 (worker 本地, 跨迭代生效) */
    int next_wait_sec = HNC_SCHED_REFRESH_INTERVAL_SEC;

    while (1) {
        pthread_mutex_lock(&sched.worker_lock);

        /* timed wait until: should_stop / refresh_requested / 60s timeout */
        if (!sched.worker_should_stop && !sched.worker_refresh_requested) {
            struct timespec ts;
            monotonic_deadline_after_sec(&ts, next_wait_sec);
            pthread_cond_timedwait(&sched.worker_cond, &sched.worker_lock, &ts);
        }

        if (sched.worker_should_stop) {
            pthread_mutex_unlock(&sched.worker_lock);
            break;
        }
        int requested = sched.worker_refresh_requested;
        sched.worker_refresh_requested = 0;
        pthread_mutex_unlock(&sched.worker_lock);

        /* 关闭热点或暂停时，旧集合、上游切换和重试均不能重新触发压制。
         * 还原由 guard 串行处理。无硬件适配器时也无需派生 ip 命令。 */
        int ifindex = 0;
        enum hotspot_state ap = hotspot_state(&ifindex);
        pthread_mutex_lock(&sched.lock);
        int suppressing = sched.limited_count > 0 || sched.force_global_disabled;
        int idle = ap == AP_OFF || (ap == AP_NO_CLIENTS && !suppressing);
        int promoted = 0;
        if (idle) {
            sched.last_sample_error = OFFLOAD_EAGAIN;
            if (ap == AP_OFF) {
                sched.adapter_retry_after = 0;
                sched.hold_restore = 0;
                cancel_suppression_locked();
            }
        } else if (suppressing || requested) {
            promoted = promote_adapter_locked();
        }
        offload_adapter_t *adapter = sched.adapter;
        pthread_mutex_unlock(&sched.lock);
        next_wait_sec = HNC_SCHED_REFRESH_INTERVAL_SEC;
        if (adapter->granularity == OFFLOAD_GRAN_NONE || idle) continue;

        time_t cyc_ts = time(NULL);
        int p_idx = 0;
        char p_name[HNC_SCHED_IFNAME_LEN] = {0};
        int p_rc = probe_primary_upstream(&p_idx, p_name, sizeof(p_name));
        struct policy policy;
        int known = load_policy(&policy);
        pthread_mutex_lock(&sched.lock);
        ap = hotspot_state(&ifindex);
        int previous = sched.primary_upstream_ifindex;
        apply_primary_upstream_locked(p_rc, p_idx, p_name);
        int old_count = sched.limited_count;
        if (ap == AP_OFF || !known || policy.mode == GUARD_OFF || !policy_current(&policy)) {
            cancel_suppression_locked();
        } else {
            /* 同一轮的授权至多沿用两个正常 guard 周期。较慢的 guard 重启后
             * 需再次显式提交；普通策略只按当前真实配置重建。 */
            int64_t now = now_mono();
            if (sched.force_global_disabled && (!now || now >= sched.force_deadline ||
                sched.force_ifindex != ifindex ||
                !same_files(&policy.files, &forced_files) || !guard_generation(NULL, &forced_guard))) {
                sched.force_global_disabled = 0;
                sched.eempty_retry_pending = 0;
            }
            /* 已归还的同一份配置不能被晚到的刷新立即重放。即使错过了
             * 关热点和启用通知，重开或新一代策略仍可重新申请。 */
            if (sched.hold_restore && (ap != restore_ap || ifindex != restore_ifindex ||
                !same_files(&policy.files, &restored_files))) sched.hold_restore = 0;
            sched.limited_count = sched.hold_restore ? 0 : policy_count(&policy, ap);
            int newly_limited = !old_count && sched.limited_count && !sched.force_global_disabled;
            int moved = p_rc == 0 && previous != sched.primary_upstream_ifindex;
            if (!sched.limited_count && !sched.force_global_disabled) {
                cancel_suppression_locked();
            } else if (promoted || newly_limited || moved || sched.eempty_retry_pending ||
                       (sched.last_quota_error == OFFLOAD_EAGAIN && p_rc == 0)) {
                trigger_adapter_disable_locked(sched.force_global_disabled, p_rc == 0);
            }
            if (sched.eempty_retry_pending && sched.eempty_fast_credits > 0) {
                sched.eempty_fast_credits--;
                next_wait_sec = HNC_SCHED_EEMPTY_FAST_RETRY_SEC;
            }
        }
        pthread_mutex_unlock(&sched.lock);
        if (ap == AP_OFF) continue;

        /* 跑 refresh (可能 sleep 5s) */
        offload_err_t e = adapter->refresh_active ? adapter->refresh_active() : OFFLOAD_ENOTSUP;
        if (e != OFFLOAD_OK && e != OFFLOAD_EAGAIN)
            fprintf(stderr, "[sched] refresh_active: %s\n", offload_err_str(e));
        pthread_mutex_lock(&sched.lock);
        sched.last_sample_error = e;
        sched.worker_last_refresh_ts = (int64_t)cyc_ts;
        sched.worker_refresh_count++;
        pthread_mutex_unlock(&sched.lock);
    }

    fprintf(stderr, "[sched] worker stopped\n");
    return NULL;
}

/* ══════════════════════════════════════════════════════════
 * 初始化 / 关闭
 * ══════════════════════════════════════════════════════════ */

int hnc_scheduler_init(void)
{
    if (sched.initialized) return 0;

    /* 探测平台 */
    platform_probe();

    sched.adapter = select_ready_adapter();
    if (!sched.adapter) return -1;
    sched.adapter_retry_after = 0;
    sched.worker_last_refresh_ts = 0;
    sched.worker_refresh_count = 0;
    sched.last_sample_error = OFFLOAD_EAGAIN;
    sched.last_quota_error = OFFLOAD_EAGAIN;
    sched.last_quota_op = "none";
    sched.hold_restore = 0;
    sched.force_deadline = 0;

    /* 避免不支持单调时钟时错误使用实时时钟等待，导致后台空转。 */
    if (pthread_mutex_init(&sched.lock, NULL) != 0) goto fail_adapter;
    if (pthread_mutex_init(&sched.worker_lock, NULL) != 0) goto fail_lock;
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) goto fail_worker_lock;
    int cond_rc = pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    if (!cond_rc) cond_rc = pthread_cond_init(&sched.worker_cond, &cattr);
    pthread_condattr_destroy(&cattr);
    if (cond_rc) goto fail_worker_lock;
    offload_set_sleep_fn(scheduler_sleep_interruptible);
    sched.force_global_disabled = 0;

    sched.limited_count = 0;
    sched.eempty_retry_pending = 0;
    sched.eempty_fast_credits = 0;
    sched.primary_upstream_ifindex = 0;
    sched.primary_upstream_ifname[0] = '\0';

    /* 启动 worker 线程 */
    offload_adapter_t *initial = sched.adapter;
    sched.worker_should_stop = 0;
    sched.worker_refresh_requested = 0;
    int rc = pthread_create(&sched.worker_tid, NULL, worker_main, NULL);
    if (rc != 0) {
        fprintf(stderr, "[sched] pthread_create worker failed: %d\n", rc);
        offload_set_sleep_fn(NULL);
        pthread_cond_destroy(&sched.worker_cond);
        goto fail_worker_lock;
    }

    pthread_mutex_lock(&sched.lock);
    sched.worker_started = 1;
    sched.initialized = 1;
    pthread_mutex_unlock(&sched.lock);

    fprintf(stderr, "[sched] init OK (adapter=%s gran=%s)\n", initial->name,
            offload_gran_str(initial->granularity));
    int ifindex = 0;
    enum hotspot_state ap = hotspot_state(&ifindex);
    if (ap == AP_OFF) return 0;
    struct policy policy;
    if (!load_policy(&policy)) return 0;
    int count = policy_count(&policy, ap);
    if (count) {
        int idx = 0;
        char name[HNC_SCHED_IFNAME_LEN] = {0};
        int rc = initial->granularity == OFFLOAD_GRAN_NONE ? -1 :
                 probe_primary_upstream(&idx, name, sizeof(name));
        pthread_mutex_lock(&sched.lock);
        ap = hotspot_state(&ifindex);
        if (policy_current(&policy)) {
            sched.limited_count = policy_count(&policy, ap);
            if (sched.limited_count && initial->granularity != OFFLOAD_GRAN_NONE) {
                apply_primary_upstream_locked(rc, idx, name);
                trigger_adapter_disable_locked(0, rc == 0);
            }
        }
        int retry = sched.eempty_retry_pending;
        pthread_mutex_unlock(&sched.lock);
        if (retry) hnc_scheduler_request_refresh();
    }

    return 0;

fail_worker_lock:
    pthread_mutex_destroy(&sched.worker_lock);
fail_lock:
    pthread_mutex_destroy(&sched.lock);
fail_adapter:
    sched.adapter->shutdown();
    return -1;
}

void hnc_scheduler_shutdown(void)
{
    if (!sched.initialized) return;

    /* 停 worker */
    if (sched.worker_started) {
        pthread_mutex_lock(&sched.worker_lock);
        sched.worker_should_stop = 1;
        pthread_cond_broadcast(&sched.worker_cond);
        pthread_mutex_unlock(&sched.worker_lock);
        pthread_join(sched.worker_tid, NULL);
        sched.worker_started = 0;
    }

    /* shutdown adapter */
    if (sched.adapter && sched.adapter->shutdown) {
        sched.adapter->shutdown();
    }

    pthread_mutex_destroy(&sched.lock);
    pthread_mutex_destroy(&sched.worker_lock);
    offload_set_sleep_fn(NULL);
    pthread_cond_destroy(&sched.worker_cond);

    sched.force_global_disabled = 0;
    sched.initialized = 0;
    fprintf(stderr, "[sched] shutdown done\n");
}

/* ══════════════════════════════════════════════════════════
 * Notify
 * ══════════════════════════════════════════════════════════ */

void hnc_scheduler_notify_device_limit_changed(const char *mac, int is_limited)
{
    if (!sched.initialized) return;
    char norm[18];
    if (normalize_mac(mac, norm) != 0) return;
    struct policy policy;
    if (!load_policy(&policy)) return;
    /* 通知可能晚于更新的配置。清限速后仍有弱网、SQM、应用或黑名单时
     * 不释放共享配额；晚到的启用事件不能重放已删除策略。 */
    if (is_limited && policy_find(&policy, norm) < 0) return;
    int ifindex = 0;
    enum hotspot_state ap = hotspot_state(&ifindex);
    if (is_limited && !policy_count(&policy, ap)) return;
    int was_global = is_limited ? 0 : guard_holds_restore();
    pthread_mutex_lock(&sched.lock);
    /* 首条收到的事件也可能是较旧的清除通知。若当前仍有策略，
     * 不能只更新数量而跳过第一次真正的申请。 */
    int wanted = policy_count(&policy, ap) && (is_limited || !sched.hold_restore);
    int promoted = wanted && promote_adapter_locked();
    int probe = wanted && (!sched.limited_count || promoted) &&
                sched.adapter->granularity != OFFLOAD_GRAN_NONE;
    pthread_mutex_unlock(&sched.lock);

    int idx = 0;
    char name[HNC_SCHED_IFNAME_LEN] = {0};
    int rc = probe ? probe_primary_upstream(&idx, name, sizeof(name)) : -1;
    int changed = 0;
    pthread_mutex_lock(&sched.lock);
    ap = hotspot_state(&ifindex);
    if (policy_current(&policy)) {
        int old = sched.limited_count;
        int count = policy_count(&policy, ap);
        if (is_limited && count) sched.hold_restore = 0;
        sched.limited_count = sched.hold_restore ? 0 : count;
        if (wanted && sched.limited_count && (!old || promoted)) {
            if (probe) apply_primary_upstream_locked(rc, idx, name);
            trigger_adapter_disable_locked(0, rc == 0);
            changed = 1;
        } else if (!is_limited && !sched.limited_count && !sched.force_global_disabled && !was_global &&
                   (old || quota_recovery_pending())) {
            /* worker 可能已先读到空配置。意图归零并不代表配额已经归还。 */
            if (!old) promote_adapter_locked();
            trigger_adapter_restore_locked();
            changed = 1;
        }
    }
    pthread_mutex_unlock(&sched.lock);
    if (changed) hnc_scheduler_request_refresh();
}

void hnc_scheduler_request_refresh(void)
{
    if (!sched.initialized || !sched.worker_started) return;
    pthread_mutex_lock(&sched.worker_lock);
    sched.worker_refresh_requested = 1;
    pthread_cond_signal(&sched.worker_cond);
    pthread_mutex_unlock(&sched.worker_lock);
}

/* ══════════════════════════════════════════════════════════
 * 强制操作 (control 命令直接驱动, 全程持 sched.lock 防并发竞态)
 * ══════════════════════════════════════════════════════════ */

offload_err_t hnc_scheduler_force_disable_global(void)
{
    if (!sched.initialized) return OFFLOAD_EINTERNAL;
    struct policy policy;
    int ifindex = 0;
    if (hotspot_state(&ifindex) == AP_OFF || !load_policy(&policy)) return OFFLOAD_EAGAIN;
    if (policy.mode == GUARD_OFF) return OFFLOAD_ENOTSUP;
    struct guard_files sources;
    if (!guard_generation(&sources, NULL)) return OFFLOAD_EAGAIN;
    pthread_mutex_lock(&sched.lock);
    promote_adapter_locked();
    enum hotspot_state ap = hotspot_state(&ifindex);
    if (ap == AP_OFF || !policy_current(&policy) || !guard_generation(NULL, &sources)) {
        pthread_mutex_unlock(&sched.lock);
        return OFFLOAD_EAGAIN;
    }
    int pending = sched.eempty_retry_pending;
    offload_err_t e = trigger_adapter_disable_locked(1, 0);
    if (e == OFFLOAD_EEMPTY || e == OFFLOAD_OK) {
        sched.force_global_disabled = 1;
        sched.force_deadline = now_mono() + 2 * HNC_SCHED_REFRESH_INTERVAL_SEC;
        sched.force_ifindex = ifindex;
        forced_files = policy.files;
        forced_guard = sources;
        sched.hold_restore = 0;
        sched.limited_count = policy_count(&policy, ap);
    }
    pthread_mutex_unlock(&sched.lock);
    if (!pending && e == OFFLOAD_EEMPTY) hnc_scheduler_request_refresh();
    return e;
}


static int quota_recovery_pending(void)
{
    const char *root = runtime_root();
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/run/offload_quota.state", root);
    if (n < 0 || (size_t)n >= sizeof(path)) return 1;
    return access(path, F_OK) == 0 || errno != ENOENT;
}

offload_err_t hnc_scheduler_force_restore_global(void)
{
    if (!sched.initialized) return OFFLOAD_EINTERNAL;

    /* 上一次进程可能在有未恢复配额时退出，关热点也需允许补探。 */
    int pending = quota_recovery_pending();
    pthread_mutex_lock(&sched.lock);
    if (pending) promote_adapter_locked();
    restore_ifindex = 0;
    restore_ap = hotspot_state(&restore_ifindex);
    sched.hold_restore = policy_files(&restored_files);
    cancel_suppression_locked();
    offload_err_t e = trigger_adapter_restore_locked();
    pthread_mutex_unlock(&sched.lock);
    return e;
}

/* ══════════════════════════════════════════════════════════
 * 查询
 * ══════════════════════════════════════════════════════════ */

void hnc_scheduler_get_summary(hnc_offload_summary_t *out)
{
    if (out == NULL) return;
    memset(out, 0, sizeof(*out));

    if (!sched.initialized) {
        snprintf(out->adapter_name, sizeof(out->adapter_name), "uninitialized");
        out->sample_error = OFFLOAD_EAGAIN;
        return;
    }

    /* 锁内完成快照，防止读取到晋级前适配器的名字和晋级后的采样数据。 */
    pthread_mutex_lock(&sched.lock);
    snprintf(out->adapter_name, sizeof(out->adapter_name),
             "%s", sched.adapter->name);
    out->adapter_type = (int)sched.adapter->type;
    out->adapter_gran = (int)sched.adapter->granularity;

    offload_status_t st;
    memset(&st, 0, sizeof(st));
    if (sched.adapter->status) sched.adapter->status(&st);

    out->sample_error            = sched.adapter->granularity == OFFLOAD_GRAN_NONE ?
                                   OFFLOAD_ENOTSUP : sched.last_sample_error;
    out->active                  = out->sample_error == OFFLOAD_OK && st.active;
    out->last_refresh_ts         = st.last_refresh_ts;
    out->last_delta_bytes        = st.last_delta_bytes;
    out->globally_disabled       = st.globally_disabled;
    int n = st.disabled_upstream_count;
    int cap = (int)(sizeof(out->disabled_upstream_ifindex) /
                    sizeof(out->disabled_upstream_ifindex[0]));
    int src_cap = (int)(sizeof(st.disabled_upstream_ifindex) /
                        sizeof(st.disabled_upstream_ifindex[0]));
    if (n < 0) n = 0;
    if (n > cap) n = cap;
    if (n > src_cap) n = src_cap;
    out->disabled_upstream_count = n;
    for (int i = 0; i < n; i++)
        out->disabled_upstream_ifindex[i] = st.disabled_upstream_ifindex[i];

    /* Scheduler 内部 (加锁)
     * v5.9.0: worker_started/ts/count 三个字段的读也移进锁内 —— 写侧
     * (worker_main 尾部)已收进 sched.lock, 旧的锁外读是形式 data race
     * (C11 UB), 挪两行零成本消除。 */
    out->limited_device_count    = sched.limited_count;
    out->last_quota_error        = sched.last_quota_error;
    snprintf(out->last_quota_op, sizeof(out->last_quota_op), "%s", sched.last_quota_op);
    out->primary_upstream_ifindex = sched.primary_upstream_ifindex;
    snprintf(out->primary_upstream_ifname,
             sizeof(out->primary_upstream_ifname),
             "%s", sched.primary_upstream_ifname);
    out->worker_running          = sched.worker_started;
    out->worker_last_refresh_ts  = sched.worker_last_refresh_ts;
    out->worker_refresh_count    = sched.worker_refresh_count;
    pthread_mutex_unlock(&sched.lock);
}

static void sched_json_escape_str(const char *src, char *dst, size_t cap)
{
    size_t j = 0U;
    if (cap == 0U)
        return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    for (size_t i = 0U; src[i] != '\0' && j + 1U < cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            if (j + 2U >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)ch;
        } else if (ch < 0x20U) {
            if (j + 6U >= cap) break;
            int w = snprintf(dst + j, cap - j, "\\u%04x", (unsigned int)ch);
            if (w <= 0) break;
            j += (size_t)w;
        } else {
            dst[j++] = (char)ch;
        }
    }
    dst[j] = '\0';
}

int hnc_scheduler_summary_to_json(const hnc_offload_summary_t *s,
                                   char *buf, size_t buf_size)
{
    if (s == NULL || buf == NULL || buf_size == 0) return -1;

    int dis_cnt = s->disabled_upstream_count;
    int cap = (int)(sizeof(s->disabled_upstream_ifindex) /
                    sizeof(s->disabled_upstream_ifindex[0]));
    if (dis_cnt < 0) dis_cnt = 0;
    if (dis_cnt > cap) dis_cnt = cap;

    /* disabled_upstream_ifindex JSON 数组 */
    char dis_arr[512] = "[]";
    if (dis_cnt > 0) {
        char *p = dis_arr;
        char *end = dis_arr + sizeof(dis_arr);
        int written = snprintf(p, (size_t)(end - p), "[");
        if (written < 0 || written >= (end - p)) goto trunc;
        p += written;
        for (int i = 0; i < dis_cnt && p < end; i++) {
            written = snprintf(p, (size_t)(end - p), "%s%d",
                               i ? "," : "",
                               s->disabled_upstream_ifindex[i]);
            if (written < 0 || written >= (end - p)) goto trunc;
            p += written;
        }
        written = snprintf(p, (size_t)(end - p), "]");
        if (written < 0 || written >= (end - p)) goto trunc;
    }
    goto ok;
trunc:
    snprintf(dis_arr, sizeof(dis_arr), "[]");
ok:
    /* clang 默认 -std=c11 下 "label followed by declaration" 是 C23 扩展,
     * 加一个空语句让标签后跟语句而非声明 */
    (void)0;

    char safe_adapter[sizeof(s->adapter_name) * 6U + 4U];
    char safe_ifname[sizeof(s->primary_upstream_ifname) * 6U + 4U];
    sched_json_escape_str(s->adapter_name, safe_adapter, sizeof(safe_adapter));
    sched_json_escape_str(s->primary_upstream_ifname, safe_ifname, sizeof(safe_ifname));

    int n = snprintf(buf, buf_size,
        "{"
        "\"adapter\":{\"name\":\"%s\",\"type\":%d,\"granularity\":%d},"
        "\"active\":%s,\"sample_available\":%s,\"sample_status\":\"%s\","
        "\"last_refresh_ts\":%lld,"
        "\"last_delta_bytes\":%llu,"
        "\"globally_disabled\":%s,"
        "\"disabled_upstream_count\":%d,"
        "\"disabled_upstream_ifindex\":%s,"
        "\"limited_device_count\":%d,"
        "\"last_quota_operation\":\"%s\",\"last_quota_status\":\"%s\","
        "\"primary_upstream_ifindex\":%d,"
        "\"primary_upstream_ifname\":\"%s\","
        "\"worker_running\":%s,"
        "\"worker_last_refresh_ts\":%lld,"
        "\"worker_refresh_count\":%lld",
        safe_adapter,
        s->adapter_type,
        s->adapter_gran,
        s->active ? "true" : "false",
        s->sample_error == OFFLOAD_OK ? "true" : "false",
        offload_err_str(s->sample_error),
        (long long)s->last_refresh_ts,
        (unsigned long long)s->last_delta_bytes,
        s->globally_disabled ? "true" : "false",
        dis_cnt,
        dis_arr,
        s->limited_device_count,
        s->last_quota_op[0] ? s->last_quota_op : "none",
        offload_err_str(s->last_quota_op[0] ? s->last_quota_error : OFFLOAD_EAGAIN),
        s->primary_upstream_ifindex,
        safe_ifname,
        s->worker_running ? "true" : "false",
        (long long)s->worker_last_refresh_ts,
        (long long)s->worker_refresh_count
    );
    if (n < 0 || (size_t)n >= buf_size) return -1;

    /* 闭合 } */
    if ((size_t)n + 2 >= buf_size) return -1;
    buf[n++] = '}';
    buf[n] = '\0';

    return n;
}
