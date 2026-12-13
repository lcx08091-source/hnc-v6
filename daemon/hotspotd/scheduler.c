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

    /* 受限设备 mac 集合 (小写存储, 简单线性数组)
     *   "aa:bb:cc:dd:ee:ff\0" = 18 bytes per slot
     *   256 slot * 18 = 4.5 KB, cache 友好
     *   线性 find/insert/remove O(N), 256 大小下 < 1µs
     */
    char              limited_macs[HNC_SCHED_MAX_LIMITED_DEVICES][18];
    int               limited_count;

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

static int is_offload_guard_fallback_active(int defer_qos)
{
    const char *hnc_dir = getenv("HNC_DIR");
    if (!hnc_dir || hnc_dir[0] == '\0')
        hnc_dir = "/data/local/hnc";

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/run/offload_guard.state", hnc_dir);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return 0;

    FILE *f = fopen(path, "re");
    if (!f)
        return 0;

    int active = 0, qos_only = 0;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strcmp(line, "fallback=1") == 0) active = 1;
        if (strcmp(line, "qos_only=1") == 0) qos_only = 1;
    }
    fclose(f);
    /* 旧版记录缺少策略分类时保守保留，避免误放黑名单和全局策略。 */
    return active && !(defer_qos && qos_only);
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

/* 在 limited_macs 中找 mac 的索引, 找不到返 -1
 * 调用方需持 sched.lock
 */
static int limited_set_find(const char *mac)
{
    for (int i = 0; i < sched.limited_count; i++)
        if (strcmp(sched.limited_macs[i], mac) == 0) return i;
    return -1;
}

/* 添加, 已存在/集合满 → 返 -1; 成功返 新索引
 * 调用方需持 sched.lock
 */
static int limited_set_add(const char *mac)
{
    if (limited_set_find(mac) >= 0) return -1;
    if (sched.limited_count >= HNC_SCHED_MAX_LIMITED_DEVICES) {
        fprintf(stderr, "[sched] limited set full (max %d), drop %s\n",
                HNC_SCHED_MAX_LIMITED_DEVICES, mac);
        return -1;
    }
    int idx = sched.limited_count++;
    snprintf(sched.limited_macs[idx], sizeof(sched.limited_macs[idx]), "%s", mac);
    return idx;
}

/* 移除, 不存在 → 返 -1; 成功返 0
 * 调用方需持 sched.lock
 */
static int limited_set_remove(const char *mac)
{
    int idx = limited_set_find(mac);
    if (idx < 0) return -1;
    /* 末尾元素填洞 */
    int last = --sched.limited_count;
    if (idx != last)
        memcpy(sched.limited_macs[idx], sched.limited_macs[last],
               sizeof(sched.limited_macs[idx]));
    sched.limited_macs[last][0] = '\0';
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

/* ══════════════════════════════════════════════════════════
 * v5.0 alpha.3 P0-B: 启动时从 rules.json 重建 limited_macs
 *
 * 背景:
 *   alpha.2 真机暴露: 重启后 BPF offload fast path 跳过 HNC HTB,
 *   下行限速失效, 除非手动 apply_device_rule.sh 重新触发 scheduler notify。
 *   根因: scheduler.limited_macs 在进程重启后清空, 但 BPF map 里的 limit=0
 *   被 framework 5-30s 内回写为 U64_MAX, HNC 无从感知应重新写入。
 *
 * 策略:
 *   init 末尾扫 rules.json, 找所有 "limit_enabled":true 的 MAC, 直接填 set。
 *   如果 count > 0 → 触发一次 adapter disable, 重建 BPF offload 屏蔽。
 *
 * 为什么不走 notify_device_limit_changed:
 *   - notify 会对每个 MAC 做 refresh_primary_upstream + adapter_trigger
 *   - N 个设备 N 次探测 = 浪费. 直接填 set, 最后一次 trigger
 *
 * 解析方式:
 *   复用 hotspotd.c 的 fread 整文件 + strstr 找 devices section 的手法,
 *   避开 JSON 解析库依赖. rules.json 典型 < 8KB。
 *
 * 锁语义:
 *   调用方必须未持 sched.lock (本函数内部 lock)。只在 init 末尾调用。
 * ══════════════════════════════════════════════════════════ */

#define HNC_RULES_MAX_BYTES (4U * 1024U * 1024U)

static char *read_rules(void)
{
    FILE *f = fopen(RULES_JSON_PATH, "re");
    if (!f) return NULL;

    /* rules.json 为普通文件，拒绝异常大小、短读及读期间增长，避免重建半份策略。 */
    struct stat st;
    if (fstat(fileno(f), &st) != 0 || st.st_size <= 0 || st.st_size > HNC_RULES_MAX_BYTES) {
        fclose(f);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    char *buf = malloc(n + 1);
    if (!buf || fread(buf, 1, n, f) != n || fgetc(f) != EOF || ferror(f)) {
        fclose(f);
        free(buf);
        return NULL;
    }
    fclose(f);
    buf[n] = '\0';

    return buf;
}

enum guard_mode { GUARD_AUTO, GUARD_OFF, GUARD_ON };

static enum guard_mode rules_mode(const char *buf)
{
    if (!buf) return GUARD_AUTO;
    const char *mode = strstr(buf, "\"clsact_bpf_mode\"");
    if (!mode) return GUARD_AUTO;
    mode += sizeof("\"clsact_bpf_mode\"") - 1;
    while (isspace((unsigned char)*mode)) mode++;
    if (*mode != ':') return GUARD_AUTO;
    mode++;
    while (isspace((unsigned char)*mode)) mode++;
    if (strncmp(mode, "\"off\"", 5) == 0) return GUARD_OFF;
    if (strncmp(mode, "\"on\"", 4) == 0) return GUARD_ON;
    return GUARD_AUTO;
}

static int guard_explicitly_off(void)
{
    char *buf = read_rules();
    enum guard_mode mode = rules_mode(buf);
    free(buf);
    return mode == GUARD_OFF;
}

static int rebuild_from_rules(int defer_qos, int *guard_fb)
{
    char *buf = read_rules();
    if (!buf) return 0;
    enum guard_mode mode = rules_mode(buf);
    if (mode == GUARD_OFF) {
        *guard_fb = 0;
        free(buf);
        return 0;
    }
    if (mode == GUARD_ON) defer_qos = 0;
    int added = 0;
    /* 定位 devices section: "devices":{...} */
    char *dev_start = strstr(buf, "\"devices\"");
    if (!dev_start || defer_qos) goto scan_blacklist;
    char *obj_start = strchr(dev_start, '{');
    if (!obj_start) { free(buf); return 0; }

    /* brace-counting 找 devices 对象结尾 (跳过嵌套, 跳过字符串内 brace)
     * hostname 里可能有 '{' 或 '}', 要识别 JSON 字符串 */
    int depth = 1;
    int in_string = 0;
    int escape = 0;
    char *dev_end = NULL;
    for (char *p = obj_start + 1; *p; p++) {
        if (escape) { escape = 0; continue; }
        if (*p == '\\') { escape = 1; continue; }
        if (*p == '"') { in_string = !in_string; continue; }
        if (in_string) continue;
        if (*p == '{') depth++;
        else if (*p == '}') {
            depth--;
            if (depth == 0) { dev_end = p; break; }
        }
    }
    if (!dev_end) { free(buf); return 0; }
    *dev_end = '\0';   /* 临时截断, devices 对象仅存在这范围 */

    /* 扫每个 MAC-key + 它的 block (brace-match) */
    char *p = obj_start + 1;
    while (p < dev_end) {
        /* 找下一个 JSON 字符串 (正确跳过 \\ 与 \" 转义) */
        char *q = strchr(p, '"');
        if (!q || q >= dev_end) break;

        char *str_end = q + 1;
        while (str_end < dev_end && *str_end) {
            if (*str_end == '\\') {
                str_end++;
                if (str_end >= dev_end || !*str_end) break;
                str_end++;
                continue;
            }
            if (*str_end == '"') break;
            str_end++;
        }
        if (str_end >= dev_end || *str_end != '"') break;

        /* 必须是 17 字符 MAC 格式且后跟 ':' 与 '{' (设备对象 key) */
        char *after_key = str_end + 1;
        while (after_key < dev_end && isspace((unsigned char)*after_key))
            after_key++;
        char *block_open = NULL;
        if (after_key < dev_end && *after_key == ':') {
            char *val_p = after_key + 1;
            while (val_p < dev_end && isspace((unsigned char)*val_p))
                val_p++;
            if (val_p < dev_end && *val_p == '{')
                block_open = val_p;
        }

        int is_mac = 0;
        if (block_open != NULL && (str_end - (q + 1)) == 17 &&
            q[3] == ':' && q[6] == ':' &&
            q[9] == ':' && q[12] == ':' && q[15] == ':') {
            is_mac = 1;
        }

        if (!is_mac) {
            p = str_end + 1;
            continue;
        }

        char mac_raw[18];
        memcpy(mac_raw, q + 1, 17);
        mac_raw[17] = '\0';

        /* brace-count 找 block 结尾 */
        int d = 1, in_s = 0, esc = 0;
        char *block_end = NULL;
        for (char *r = block_open + 1; r < dev_end && *r; r++) {
            if (esc) { esc = 0; continue; }
            if (*r == '\\') { esc = 1; continue; }
            if (*r == '"') { in_s = !in_s; continue; }
            if (in_s) continue;
            if (*r == '{') d++;
            else if (*r == '}') { d--; if (d == 0) { block_end = r; break; } }
        }
        if (!block_end) break;

        /* 在 block 内精确找 "limit_enabled": true 或 "delay_enabled": true */
        char saved = *(block_end + 1);
        *(block_end + 1) = '\0';
        int has_limit = json_bool_true_in_block(block_open, "limit_enabled") ||
                        json_bool_true_in_block(block_open, "delay_enabled");
        *(block_end + 1) = saved;

        if (has_limit) {
            char norm[18];
            if (normalize_mac(mac_raw, norm) == 0) {
                pthread_mutex_lock(&sched.lock);
                if (limited_set_add(norm) >= 0) {
                    added++;
                }
                pthread_mutex_unlock(&sched.lock);
            }
        }

        p = block_end + 1;
    }

    *dev_end = '}';   /* 复位 */

scan_blacklist:
    (void)0;
    /* 同步扫描顶层 "blacklist":[...] 数组, 与 apply_device_rule.sh bl_add notify_offload 对称 */
    char *arr_open = NULL;
    for (char *bl_cur = buf; (bl_cur = strstr(bl_cur, "\"blacklist\"")) != NULL; bl_cur += 11) {
        char *c = bl_cur + 11;
        while (*c && isspace((unsigned char)*c)) c++;
        if (*c != ':') continue;
        c++;
        while (*c && isspace((unsigned char)*c)) c++;
        if (*c == '[') {
            arr_open = c;
            break;
        }
    }
    if (arr_open) {
        int in_s = 0, esc = 0;
        char *arr_end = NULL;
        for (char *r = arr_open + 1; *r; r++) {
            if (esc) { esc = 0; continue; }
            if (*r == '\\') { esc = 1; continue; }
            if (*r == '"') { in_s = !in_s; continue; }
            if (in_s) continue;
            if (*r == ']') { arr_end = r; break; }
        }
        char *bp = arr_open + 1;
        while (arr_end && bp < arr_end) {
            char *bq = strchr(bp, '"');
            if (!bq || bq >= arr_end) break;
            char *be = bq + 1;
            while (be < arr_end && *be) {
                if (*be == '\\') { be++; if (be < arr_end && *be) be++; continue; }
                if (*be == '"') break;
                be++;
            }
            if (be >= arr_end || *be != '"') break;
            if ((be - (bq + 1)) == 17) {
                char mac_raw[18], norm[18];
                memcpy(mac_raw, bq + 1, 17);
                mac_raw[17] = '\0';
                if (normalize_mac(mac_raw, norm) == 0) {
                    pthread_mutex_lock(&sched.lock);
                    if (limited_set_add(norm) >= 0) {
                        added++;
                    }
                    pthread_mutex_unlock(&sched.lock);
                }
            }
            bp = be + 1;
        }
    }

    if (added > 0) {
        fprintf(stderr, "[sched] rebuild: %d limited device(s) from rules.json\n",
                added);
    } else {
        fprintf(stderr, "[sched] rebuild: no limited devices in rules.json\n");
    }
    free(buf);
    return added;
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
 * 而主线程 IPC(OFFLOAD_NOTIFY_LIMIT / OFFLOAD_STATUS, hotspotd.c:1144/1154)
 * 抢同一把锁 —— ip 命令被 ROM 挂起时整个 hotspotd(设备发现/JSON 写出/
 * 全部 IPC)一起冻死。现在四个调用点(init / init-rebuild / worker / notify)
 * 一律"锁外 probe → 锁内 apply"。 */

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

static void trigger_adapter_disable_locked(void)
{
    if (sched.adapter == NULL) return;
    offload_adapter_t *a = sched.adapter;

    switch (a->granularity) {
    case OFFLOAD_GRAN_PER_UPSTREAM: {
        if (sched.primary_upstream_ifindex <= 0) {
            /* alpha.2: upstream 探测全部 tier 失败时, 自动降级到 global disable
             * 避免 scheduler 集合 limited_count>0 但 BPF 从未被写入的尴尬。
             * 后果: 所有 upstream 都被禁 offload (跟 global 模式等价), 但
             * 对用户来说"限速生效"比"精准限某个上游但无效"重要。
             * 主要出现在 ColorOS 5G 策略路由 + 网络瞬态切换场景。 */
            if (a->disable_global) {
                offload_err_t e = a->disable_global();
                fprintf(stderr, "[sched] no primary upstream → fallback disable_global: %s\n",
                        offload_err_str(e));
                /* v5.9.0: 空 map 不再被当成功 —— 置重试标记, worker 5s 短周期
                 * 重探 (冷启 map 未填充的窗口从最坏 60s 缩到 ~5s)。 */
                if (e == OFFLOAD_EEMPTY) {
                    sched.eempty_retry_pending = 1;
                    fprintf(stderr, "[sched] disable_global: map empty, will re-try (fast credits=%d)\n",
                            sched.eempty_fast_credits);
                } else if (e == OFFLOAD_OK) {
                    sched.eempty_retry_pending = 0;
                    sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
                }
            } else {
                fprintf(stderr, "[sched] no primary upstream AND no disable_global support\n");
            }
            return;
        }
        if (a->disable_upstream == NULL) {
            fprintf(stderr, "[sched] adapter %s missing disable_upstream\n", a->name);
            return;
        }
        offload_err_t e = a->disable_upstream(sched.primary_upstream_ifindex);
        fprintf(stderr, "[sched] disable_upstream(ifindex=%d ifname=%s): %s\n",
                sched.primary_upstream_ifindex,
                sched.primary_upstream_ifname,
                offload_err_str(e));
        break;
    }
    case OFFLOAD_GRAN_GLOBAL: {
        if (a->disable_global == NULL) return;
        offload_err_t e = a->disable_global();
        fprintf(stderr, "[sched] disable_global: %s\n", offload_err_str(e));
        /* v5.9.0: EEMPTY → 快速重试 (同上 fallback 分支) */
        if (e == OFFLOAD_EEMPTY) {
            sched.eempty_retry_pending = 1;
        } else if (e == OFFLOAD_OK) {
            sched.eempty_retry_pending = 0;
            sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
        }
        break;
    }
    case OFFLOAD_GRAN_NONE:
    case OFFLOAD_GRAN_PER_DEVICE:    /* alpha.1 不实现 per-device 路径 */
    default:
        break;
    }
}

static void trigger_adapter_restore_locked(void)
{
    sched.eempty_retry_pending = 0;
    sched.eempty_fast_credits  = 0;

    if (sched.adapter == NULL) return;
    offload_adapter_t *a = sched.adapter;

    switch (a->granularity) {
    case OFFLOAD_GRAN_PER_UPSTREAM: {
        /* alpha.2: 对称 fallback. 如果 disable 走的是 global 降级,
         * restore 也走 global 才能解, 否则 restore_upstream(0) 毫无意义。
         * restore_global 仅还原 adapter 记录的本进程实际改写项。 */
        if (a->restore_global) {
            offload_err_t e = a->restore_global();
            fprintf(stderr, "[sched] restore (via global): %s\n", offload_err_str(e));
        } else if (a->restore_upstream && sched.primary_upstream_ifindex > 0) {
            offload_err_t e = a->restore_upstream(sched.primary_upstream_ifindex);
            fprintf(stderr, "[sched] restore_upstream(ifindex=%d): %s\n",
                    sched.primary_upstream_ifindex, offload_err_str(e));
        }
        break;
    }
    case OFFLOAD_GRAN_GLOBAL: {
        if (a->restore_global == NULL) return;
        offload_err_t e = a->restore_global();
        fprintf(stderr, "[sched] restore_global: %s\n", offload_err_str(e));
        break;
    }
    case OFFLOAD_GRAN_NONE:
    case OFFLOAD_GRAN_PER_DEVICE:
    default:
        break;
    }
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

enum hotspot_state { AP_OFF, AP_ACTIVE, AP_NO_CLIENTS };

/* 启动时 service 可能尚未写 hnc_state，此时交给看门狗在 ACTIVE 后唤醒。
 * 只信当前接口的新鲜零客户端快照；设备表先更新时不能错过首台设备。 */
static enum hotspot_state hotspot_state(void)
{
    const char *root = getenv("HNC_DIR");
    if (!root || !*root) root = "/data/local/hnc";
    char path[512], state[64], buf[1024];
    if (strlen(root) + 32 >= sizeof(path)) return AP_OFF;
    snprintf(path, sizeof(path), "%s/data/hnc.paused", root);
    if (access(path, F_OK) == 0) return AP_OFF;
    snprintf(path, sizeof(path), "%s/run/hnc_state", root);
    FILE *f = fopen(path, "re");
    if (!f) return AP_OFF;
    int ok = fgets(state, sizeof(state), f) != NULL;
    fclose(f);
    if (!ok || strncmp(state, "ACTIVE:", 7) != 0) return AP_OFF;
    state[strcspn(state, "\r\n")] = '\0';
    const char *ifc = state + 7;
    if (!*ifc || strlen(ifc) >= IFNAMSIZ || strchr(ifc, '/')) return AP_OFF;
    snprintf(path, sizeof(path), "/sys/class/net/%s", ifc);
    if (access(path, F_OK) != 0 && errno == ENOENT) return AP_OFF;

    struct stat st;
    snprintf(path, sizeof(path), "%s/run/devices.flat", root);
    if (stat(path, &st) == 0 && st.st_size > 0) return AP_ACTIVE;
    snprintf(path, sizeof(path), "%s/run/activity.json", root);
    f = fopen(path, "re");
    if (!f) return AP_ACTIVE;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    int valid = feof(f) && !ferror(f);
    fclose(f);
    buf[n] = '\0';
    char match[96];
    snprintf(match, sizeof(match), "\"hotspot_iface\":\"%s\"", ifc);
    long long ts = 0;
    long long now = (long long)time(NULL);
    if (valid && sscanf(buf, "{\"ts\":%lld", &ts) == 1 && ts > 0 &&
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
        enum hotspot_state ap = hotspot_state();
        pthread_mutex_lock(&sched.lock);
        int suppressing = sched.limited_count > 0 || sched.force_global_disabled;
        int idle = ap == AP_OFF || (ap == AP_NO_CLIENTS && !suppressing);
        int promoted = 0;
        if (idle) {
            sched.last_sample_error = OFFLOAD_EAGAIN;
            if (ap == AP_OFF) {
                /* 关热点后丢弃旧意图。已写入的配额另有恢复记录，由守卫撤销。 */
                sched.adapter_retry_after = 0;
                sched.limited_count = 0;
                sched.force_global_disabled = 0;
                sched.eempty_retry_pending = 0;
                sched.eempty_fast_credits = 0;
            }
        } else if (suppressing || requested) {
            promoted = promote_adapter_locked();
        }
        offload_adapter_t *adapter = sched.adapter;
        pthread_mutex_unlock(&sched.lock);
        if (adapter->granularity == OFFLOAD_GRAN_NONE || idle) {
            next_wait_sec = HNC_SCHED_REFRESH_INTERVAL_SEC;
            continue;
        }

        time_t cyc_ts = time(NULL);
        int p_idx = 0;
        char p_name[HNC_SCHED_IFNAME_LEN] = {0};
        int p_rc = probe_primary_upstream(&p_idx, p_name, sizeof(p_name));
        /* 探测过程中用户可能刚好暂停或关热点，不能按旧状态重新压制。 */
        if (hotspot_state() == AP_OFF) {
            next_wait_sec = HNC_SCHED_REFRESH_INTERVAL_SEC;
            continue;
        }

        pthread_mutex_lock(&sched.lock);
        int prev_ifindex = sched.primary_upstream_ifindex;
        apply_primary_upstream_locked(p_rc, p_idx, p_name);
        int now_ifindex = sched.primary_upstream_ifindex;
        int has_suppression = (sched.limited_count > 0 || sched.force_global_disabled);
        /* 关键: 之前没探到 (=0) 现在探到了, 且当前有限速/全局压制 → 立即触发
         * disable. 否则即便探到上游, adapter 状态还停留在
         * "fallback disable_global", 不会切换到精准 disable_upstream. */
        int need_retrigger = has_suppression &&
                             (promoted || (prev_ifindex == 0 && now_ifindex > 0));
        /* 上游切换 (e.g. WiFi 下线切 4G): 老 ifindex 还在 disabled_set
         * 里, 新 ifindex 没被 disable. 也要 retrigger. */
        if (prev_ifindex > 0 && now_ifindex > 0 && prev_ifindex != now_ifindex
            && has_suppression) {
            need_retrigger = 1;
        }
        if (need_retrigger) {
            fprintf(stderr, "[sched] periodic re-probe: upstream %d -> %d, retriggering disable\n",
                    prev_ifindex, now_ifindex);
            if (sched.force_global_disabled && sched.adapter && sched.adapter->disable_global) {
                offload_err_t ge = sched.adapter->disable_global();
                if (ge == OFFLOAD_EEMPTY) {
                    sched.eempty_retry_pending = 1;
                } else if (ge == OFFLOAD_OK) {
                    sched.eempty_retry_pending = 0;
                    sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
                }
            } else {
                trigger_adapter_disable_locked();
            }
        }
        /* v5.9.0: EEMPTY 待重试且仍有限速设备或全局压制 → 本轮直接重触发一次 */
        if (sched.eempty_retry_pending && has_suppression && !need_retrigger) {
            sched.eempty_retry_pending = 0;
            fprintf(stderr, "[sched] EEMPTY re-try: triggering disable again\n");
            if (sched.force_global_disabled && sched.adapter && sched.adapter->disable_global) {
                offload_err_t ge = sched.adapter->disable_global();
                if (ge == OFFLOAD_EEMPTY) {
                    sched.eempty_retry_pending = 1;
                } else if (ge == OFFLOAD_OK) {
                    sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
                }
            } else {
                trigger_adapter_disable_locked();   /* 仍空会再次置 pending */
            }
        }
        /* 决定下一轮等待: 若已无限速且无全局压制则清零 pending, 否则有快速额度时 5s, 其余回落 60s */
        next_wait_sec = HNC_SCHED_REFRESH_INTERVAL_SEC;
        if (!has_suppression) {
            sched.eempty_retry_pending = 0;
            sched.eempty_fast_credits  = 0;
        } else if (sched.eempty_retry_pending && sched.eempty_fast_credits > 0) {
            sched.eempty_fast_credits--;
            next_wait_sec = HNC_SCHED_EEMPTY_FAST_RETRY_SEC;
        }
        pthread_mutex_unlock(&sched.lock);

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
    enum hotspot_state ap = hotspot_state();
    if (ap == AP_OFF) return 0;
    int guard_fb = is_offload_guard_fallback_active(ap == AP_NO_CLIENTS);
    int rebuilt = rebuild_from_rules(ap == AP_NO_CLIENTS, &guard_fb);
    /* 初次探测失败时保留设备意图。下一次显式刷新或工作线程重选后补齐。 */
    if (initial->granularity == OFFLOAD_GRAN_NONE) return 0;
    if (rebuilt > 0 || guard_fb) {
        int p_idx = 0;
        char p_name[HNC_SCHED_IFNAME_LEN] = {0};
        int p_rc = probe_primary_upstream(&p_idx, p_name, sizeof(p_name));
        int reb_ifindex = 0;
        char reb_ifname[HNC_SCHED_IFNAME_LEN] = {0};

        pthread_mutex_lock(&sched.lock);
        apply_primary_upstream_locked(p_rc, p_idx, p_name);
        sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
        if (guard_fb && sched.adapter->disable_global) {
            offload_err_t ge = sched.adapter->disable_global();
            sched.force_global_disabled = ge == OFFLOAD_OK || ge == OFFLOAD_EEMPTY;
            sched.eempty_retry_pending = ge == OFFLOAD_EEMPTY;
        } else {
            trigger_adapter_disable_locked();
        }
        reb_ifindex = sched.primary_upstream_ifindex;
        snprintf(reb_ifname, sizeof(reb_ifname), "%s", sched.primary_upstream_ifname);
        int retry = sched.eempty_retry_pending;
        pthread_mutex_unlock(&sched.lock);
        if (retry) hnc_scheduler_request_refresh();

        fprintf(stderr, "[sched] rebuild: triggered adapter disable (count=%d global_fb=%d upstream=%s/%d)\n",
                rebuilt,
                guard_fb,
                reb_ifname,
                reb_ifindex);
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
    if (is_limited && hotspot_state() == AP_OFF) return;

    char norm[18];
    if (normalize_mac(mac, norm) != 0) {
        fprintf(stderr, "[sched] notify: invalid mac '%s'\n", mac ? mac : "(null)");
        return;
    }

    int old_count, new_count;
    int triggered_disable = 0, triggered_restore = 0;

    /* 仅在可能发生 0 -> >0 跃迁时于锁外探测主上游, 避免批量限速/解除限速时重复探测;
     * 解限分支于锁外检查 offload_guard.state, 避免持锁做文件 I/O */
    int may_need_probe = 0, promoted = 0;
    int ext_guard_fb = 0;
    if (is_limited) {
        if (guard_explicitly_off()) return;
        pthread_mutex_lock(&sched.lock);
        promoted = promote_adapter_locked();
        may_need_probe = (sched.limited_count == 0 || promoted) &&
                         sched.adapter->granularity != OFFLOAD_GRAN_NONE;
        pthread_mutex_unlock(&sched.lock);
    } else {
        ext_guard_fb = is_offload_guard_fallback_active(0);
    }

    int p_idx = 0;
    char p_name[HNC_SCHED_IFNAME_LEN] = {0};
    int p_rc = -1;
    int did_probe = 0;
    if (may_need_probe) {
        p_rc = probe_primary_upstream(&p_idx, p_name, sizeof(p_name));
        if (hotspot_state() == AP_OFF) return;
        did_probe = 1;
    }

    pthread_mutex_lock(&sched.lock);
    old_count = sched.limited_count;

    if (is_limited) {
        limited_set_add(norm);    /* 已存在则 noop */
    } else {
        limited_set_remove(norm); /* 不存在则 noop */
    }
    new_count = sched.limited_count;

    /* 状态机: 0 → >0 / >0 → 0 */
    if ((old_count == 0 || promoted) && new_count > 0) {
        if (did_probe)
            apply_primary_upstream_locked(p_rc, p_idx, p_name);
        sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
        triggered_disable = 1;
    } else if (old_count > 0 && new_count == 0) {
        if (sched.force_global_disabled || ext_guard_fb) {
            if (ext_guard_fb)
                sched.force_global_disabled = 1;
            fprintf(stderr,
                    "[sched] last limited device removed while global offload suppression active; skipping restore_global\n");
        } else {
            sched.eempty_retry_pending = 0;
            sched.eempty_fast_credits  = 0;
            triggered_restore = 1;
        }
    }

    if (triggered_disable)  trigger_adapter_disable_locked();
    if (triggered_restore)  trigger_adapter_restore_locked();

    pthread_mutex_unlock(&sched.lock);

    if (triggered_disable || triggered_restore) {
        /* 状态变化后请求 worker 立即 refresh, 让 active 状态尽快反映 */
        hnc_scheduler_request_refresh();
    }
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
    if (hotspot_state() == AP_OFF) return OFFLOAD_EAGAIN;
    if (guard_explicitly_off()) return OFFLOAD_ENOTSUP;

    pthread_mutex_lock(&sched.lock);
    promote_adapter_locked();
    if (sched.adapter->disable_global == NULL) {
        pthread_mutex_unlock(&sched.lock);
        return OFFLOAD_ENOTSUP;
    }
    offload_err_t e = sched.adapter->disable_global();
    int first_empty = e == OFFLOAD_EEMPTY && !sched.eempty_retry_pending;
    if (e == OFFLOAD_EEMPTY || e == OFFLOAD_OK) {
        sched.force_global_disabled = 1;
        sched.eempty_retry_pending = e == OFFLOAD_EEMPTY;
        if (first_empty) sched.eempty_fast_credits = HNC_SCHED_EEMPTY_FAST_RETRIES;
    }
    pthread_mutex_unlock(&sched.lock);
    if (first_empty) hnc_scheduler_request_refresh();
    return e;
}

static int quota_recovery_pending(void)
{
    const char *root = getenv("HNC_DIR");
    if (!root || !*root) root = "/data/local/hnc";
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
    if (sched.adapter == NULL || sched.adapter->restore_global == NULL) {
        pthread_mutex_unlock(&sched.lock);
        return OFFLOAD_ENOTSUP;
    }
    sched.force_global_disabled = 0;
    sched.limited_count         = 0; /* 强制 restore 隐含清空集合与重试状态 */
    sched.eempty_retry_pending  = 0;
    sched.eempty_fast_credits   = 0;
    offload_err_t e = sched.adapter->restore_global();
    pthread_mutex_unlock(&sched.lock);
    if ((e == OFFLOAD_OK || e == OFFLOAD_EEMPTY) && quota_recovery_pending()) return OFFLOAD_EAGAIN;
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
