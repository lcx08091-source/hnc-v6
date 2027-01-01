/* test_hotspotd_ipc.c — v5.33: 只剩硬件加速兜底 + 控制接口的 hotspotd。
 *
 * 沿用方案 G: #define HNC_TEST_MODE 后 include hotspotd.c, main() / 打开 socket /
 * 信号被排除, 测真实的 handle_client / nl_process /
 * count_devices_in_file_at(调度器用桩记调用次数):
 *   1. count_devices_in_file_at: 两台设备 / hostname 含 "mac":" 字样不误数 /
 *      空对象 / 文件不存在。
 *   2. 控制接口(socketpair 喂真实 handle_client):
 *      REFRESH → touch run/devices.refresh(Go 写者看到就全量扫), 回 OK:queued;
 *      STATUS  → running:1 devices:<数 devices.json> pid:<pid>;
 *      GET_DEVICES → 原样转发 devices.json; 不认识的命令 → ERR。
 *   3. nl_process: 链路事件(RTM_NEWLINK / DELLINK)请求 offload 重探, 邻居事件
 *      一律不管(设备发现归 Go 看门狗)。
 *
 * 「改动前会失败」: v5.32 的 hotspotd 默认(不带 --no-discovery)REFRESH 不碰
 * run/devices.refresh、STATUS 报自己设备表的台数; 也没有 g_devices_path /
 * g_refresh_path, 本文件在 v5.32 上编译失败。
 *
 * 编译(在 test/unit/test_v533_hotspotd_ipc_c.sh 里):
 *   cc -std=gnu11 -D_GNU_SOURCE -I.. -o t test_hotspotd_ipc.c ../hnc_helpers.c
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

/* 只替换被测编译单元的调用，socketpair、观察者及实际文件仍使用系统接口。 */
enum fault { NONE, SPACE, INTERRUPT, SHORT, TRUNCATE, FULL, CORRUPT, TIME_IO, TIME_NOOP };
static enum fault inject;

static ssize_t test_write(int fd, const void *buf, size_t n) {
    enum fault f = inject;
    if (f == FULL || f == SPACE || f == INTERRUPT) {
        if (f != FULL) inject = NONE;
        errno = f == INTERRUPT ? EINTR : ENOSPC;
        return -1;
    }
    if (f == SHORT || f == CORRUPT) {
        inject = NONE;
        if (f == SHORT) return write(fd, buf, 1);
        char wrong[32] = {0};
        return write(fd, wrong, n);
    }
    return write(fd, buf, n);
}

static int test_truncate(int fd, off_t len) {
    if (inject == TRUNCATE) {
        inject = NONE;
        errno = EIO;
        return -1;
    }
    return ftruncate(fd, len);
}

static int test_time(int fd, const struct timespec times[2]) {
    if (inject == TIME_IO) { errno = EIO; return -1; }
    if (inject == TIME_NOOP) return 0;
    return futimens(fd, times);
}

#define HNC_TEST_MODE 1
#define write test_write
#define ftruncate test_truncate
#define futimens test_time
#include "../hotspotd.c"
#undef write
#undef ftruncate
#undef futimens

/* offload 调度器桩(真实实现在 scheduler.c, 会拖 BPF 依赖) */
static int g_refresh_calls = 0;
int hnc_scheduler_init(void) { return -1; }
void hnc_scheduler_shutdown(void) {}
void hnc_scheduler_notify_device_limit_changed(const char *mac, int f) {
    (void)mac; (void)f;
}
void hnc_scheduler_request_refresh(void) { g_refresh_calls++; }
offload_err_t hnc_scheduler_force_disable_global(void) { return OFFLOAD_EEMPTY; }
offload_err_t hnc_scheduler_force_restore_global(void) { return OFFLOAD_EEMPTY; }
void hnc_scheduler_get_summary(hnc_offload_summary_t *out) {
    if (out) memset(out, 0, sizeof(*out));
}
int hnc_scheduler_summary_to_json(const hnc_offload_summary_t *s,
                                  char *buf, size_t cap) {
    (void)s; (void)buf; (void)cap;
    return -1;
}
const char *offload_err_str(offload_err_t e) { (void)e; return "STUB"; }

static int g_fail = 0;

static void check(const char *name, int got, int want) {
    if (got != want) {
        printf("  FAIL %s: got %d want %d\n", name, got, want);
        g_fail++;
    } else {
        printf("  ok %s = %d\n", name, got);
    }
}

static void check_str(const char *name, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        printf("  FAIL %s: got [%s] want [%s]\n", name, got, want);
        g_fail++;
    } else {
        printf("  ok %s\n", name);
    }
}

static void write_tmp(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) { perror("write_tmp"); exit(2); }
    fputs(content, f);
    fclose(f);
}

/* 经 socketpair 喂一条命令给真实的 handle_client, 收完回复(它会 close 自己那端) */
static void ipc(const char *req, char *resp, size_t cap) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { perror("socketpair"); exit(2); }
    if (write(sv[1], req, strlen(req)) != (ssize_t)strlen(req)) { perror("write"); exit(2); }
    handle_client(sv[0]);
    size_t off = 0;
    for (;;) {
        ssize_t n = read(sv[1], resp + off, cap - 1 - off);
        if (n <= 0) break;
        off += (size_t)n;
        if (off >= cap - 1) break;
    }
    resp[off] = '\0';
    close(sv[1]);
}

/* 把一条 netlink 消息(只有头)经 datagram socketpair 喂给真实的 nl_process */
static void nl_feed(unsigned short type) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) { perror("socketpair"); exit(2); }
    struct { struct nlmsghdr h; char pad[64]; } m;
    memset(&m, 0, sizeof(m));
    m.h.nlmsg_len = NLMSG_LENGTH(32);
    m.h.nlmsg_type = type;
    if (write(sv[1], &m, m.h.nlmsg_len) < 0) { perror("write nl"); exit(2); }
    nl_process(sv[0]);
    close(sv[0]);
    close(sv[1]);
}

static void test_pid(const char *dir) {
    char path[512], old[512], expected[32];
    snprintf(path, sizeof(path), "%s/hotspotd.pid", dir);
    snprintf(old, sizeof(old), "%s/hotspotd.pid.previous", dir);
    snprintf(expected, sizeof(expected), "%d\n", (int)getpid());
    g_pid_path = path;
    const struct { enum fault fault; const char *label; } cases[] = {
        {SPACE, "ENOSPC"}, {INTERRUPT, "EINTR"}, {SHORT, "短写"},
        {TRUNCATE, "截断失败"}, {CORRUPT, "写后校验"}, {NONE, "恢复"}
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        write_tmp(path, "87234\n");
        inject = cases[i].fault;
        check(cases[i].label, write_pid(), 0);
        check("注入已触发", inject, NONE);
        char actual[32] = {0};
        check("登记完整", (int)pread(g_pid_lock_fd, actual, sizeof(actual)-1, 0), (int)strlen(expected));
        check_str("登记属于持锁者", actual, expected);
        check("第二实例不得进入", write_pid() < 0, 1);
        if (i == 0) {
            check("移走锁文件", rename(path, old), 0);
            write_tmp(path, "87234\n");
            cleanup_pid();
            check("旧实例保留另一代文件", access(path, F_OK), 0);
            unlink(old);
            unlink(path);
        } else {
            cleanup_pid();
        }
    }
    inject = FULL;
    check("写入持续失败拒绝进入服务", write_pid() < 0, 1);
    check("失败释放描述符", g_pid_lock_fd, -1);
    inject = NONE;
    check("故障后重新取得锁", write_pid(), 0);
    cleanup_pid();
    g_pid_path = NULL;
}

int main(void) {
    const char *dir = getenv("TMPDIR");
    char p1[512], p2[512], p3[512], pr[512], want[256], resp[4096];
    if (!dir || !*dir) dir = "/tmp";
    snprintf(p1, sizeof(p1), "%s/ndev_two.json", dir);
    snprintf(p2, sizeof(p2), "%s/ndev_odd.json", dir);
    snprintf(p3, sizeof(p3), "%s/ndev_empty.json", dir);
    snprintf(pr, sizeof(pr), "%s/devices.refresh", dir);

    test_pid(dir);

    /* 1) count_devices_in_file_at */
    const char *two =
        "{\"aa:bb:cc:dd:ee:01\":{\"ip\":\"192.168.43.101\",\"mac\":\"aa:bb:cc:dd:ee:01\"},"
        "\"aa:bb:cc:dd:ee:02\":{\"ip\":\"192.168.43.102\",\"mac\":\"aa:bb:cc:dd:ee:02\"}}";
    write_tmp(p1, two);
    check("两台设备", count_devices_in_file_at(p1), 2);
    write_tmp(p2,
        "{\"aa:bb:cc:dd:ee:01\":{\"ip\":\"1.2.3.4\",\"mac\":\"aa:bb:cc:dd:ee:01\","
        "\"hostname\":\"my \\\"mac\\\":\\\"x\",\"hostname_src\":\"manual\"}}");
    check("hostname 含引号不误数", count_devices_in_file_at(p2), 1);
    write_tmp(p3, "{}");
    check("空对象", count_devices_in_file_at(p3), 0);
    check("文件不存在", count_devices_in_file_at("/nonexistent/xx.json"), 0);

    /* 2) 控制接口 */
    g_devices_path = p1;
    g_refresh_path = pr;
    unlink(pr);
    ipc("REFRESH\n", resp, sizeof(resp));
    check_str("REFRESH 回复", resp, "OK:queued\n");
    check("REFRESH touch 了 run/devices.refresh", access(pr, F_OK) == 0, 1);

    g_refresh_path = dir;
    ipc("REFRESH\n", resp, sizeof(resp));
    check("无法创建标记时报错", strncmp(resp, "ERR:", 4), 0);
    g_refresh_path = pr;
    write_tmp(pr, "request-id");
    struct timespec past[2] = {{1600000000, 0}, {1600000000, 0}};
    check("设置初始时间", utimensat(AT_FDCWD, pr, past, 0), 0);
    for (inject = TIME_IO; inject <= TIME_NOOP; ++inject) {
        ipc("REFRESH\n", resp, sizeof(resp));
        check("更新时间失败或未改变时报错", strncmp(resp, "ERR:", 4), 0);
    }
    inject = NONE;
    ipc("REFRESH\n", resp, sizeof(resp));
    check_str("重试确实更新", resp, "OK:queued\n");
    struct stat updated;
    check("更新文件保留现有请求", stat(pr, &updated) == 0 &&
          updated.st_mtime != past[1].tv_sec && updated.st_size == 10, 1);

    ipc("STATUS\n", resp, sizeof(resp));
    snprintf(want, sizeof(want), "running:1 devices:2 pid:%d\n", (int)getpid());
    check_str("STATUS 数 devices.json", resp, want);

    ipc("GET_DEVICES\n", resp, sizeof(resp));
    check_str("GET_DEVICES 原样转发", resp, two);

    ipc("SCAN_ARP\n", resp, sizeof(resp));
    check_str("不认识的命令", resp, "ERR:unknown command\n");

    /* 3) nl_process: 只管链路事件 */
    g_refresh_calls = 0;
    nl_feed(RTM_NEWLINK);
    check("RTM_NEWLINK → 重探 offload", g_refresh_calls, 1);
    nl_feed(RTM_DELLINK);
    check("RTM_DELLINK → 重探 offload", g_refresh_calls, 2);
    nl_feed(RTM_NEWNEIGH);
    nl_feed(RTM_DELNEIGH);
    check("邻居事件不管", g_refresh_calls, 2);

    /* 链路事件在接收缓冲区之外时，截断必须触发全量重探。 */
    {
        int sv[2];
        unsigned char packet[8192 + NLMSG_HDRLEN] = {0};
        struct nlmsghdr first = { .nlmsg_len = 8192, .nlmsg_type = RTM_NEWNEIGH };
        struct nlmsghdr last = { .nlmsg_len = NLMSG_HDRLEN, .nlmsg_type = RTM_NEWLINK };
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) { perror("socketpair"); exit(2); }
        memcpy(packet, &first, sizeof(first));
        memcpy(packet + 8192, &last, sizeof(last));
        if (send(sv[1], packet, sizeof(packet), 0) != (ssize_t)sizeof(packet)) {
            perror("send truncated netlink"); exit(2);
        }
        nl_process(sv[0]);
        check("截断 datagram 中丢失的链路事件触发重探", g_refresh_calls, 3);
        close(sv[0]);
        close(sv[1]);
    }

    g_devices_path = NULL;
    g_refresh_path = NULL;
    printf(g_fail ? "FAIL: %d\n" : "OK test_hotspotd_ipc\n", g_fail);
    return g_fail ? 1 : 0;
}
