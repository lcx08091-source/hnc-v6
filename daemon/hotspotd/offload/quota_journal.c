/* 保存进程异常退出后仍需归还的原始配额。
 * 只持有一个定长小文件，不能把上一轮手机启动的 ifindex 用到新内核。
 * SPDX-License-Identifier: GPL-2.0
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "quota_journal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HNC_QUOTA_V1 0x484e4301U

struct quota_record {
    uint32_t magic;
    uint32_t map_id;
    uint32_t count;
    uint32_t checksum;
    char boot_id[40];
    struct hnc_quota_entry entries[HNC_QUOTA_MAX];
};

_Static_assert(sizeof(struct hnc_quota_entry) == 16, "quota entry ABI");
_Static_assert(offsetof(struct quota_record, entries) == 56, "quota header ABI");
_Static_assert(sizeof(struct quota_record) == 56 + 16 * HNC_QUOTA_MAX, "quota record ABI");

static int run_path(char path[PATH_MAX], const char *name)
{
    const char *root = getenv("HNC_DIR");
    if (!root || !*root) root = "/data/local/hnc";
    int n = snprintf(path, PATH_MAX, "%s/run/%s", root, name);
    if (n < 0 || n >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int current_boot(char out[40])
{
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, 39);
    int err = errno;
    close(fd);
    if (n < 0) { errno = err; return -1; }
    if (n == 37 && out[36] == '\n') out[--n] = '\0';
    if (n != 36) { errno = EINVAL; return -1; }
    for (size_t i = 0; i < 36; i++) {
        int sep = i == 8 || i == 13 || i == 18 || i == 23;
        if (sep ? out[i] != '-' : !isxdigit((unsigned char)out[i])) {
            errno = EINVAL;
            return -1;
        }
    }
    return 0;
}

/* 只用于发现损坏。目录由安装器设为 0700，文件 0600 且拒绝跟随软链接。 */
static uint32_t checksum(const struct quota_record *rec)
{
    const unsigned char *bytes = (const unsigned char *)rec;
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < sizeof(*rec); ++i) h = (h ^ bytes[i]) * 16777619U;
    return h;
}

int hnc_quota_load(uint32_t map_id, struct hnc_quota_entry *entries, int *count)
{
    char file[PATH_MAX], boot[40] = {0};
    if (!map_id) { errno = EINVAL; return -1; }
    if (run_path(file, "offload_quota.state") != 0) return -1;
    int fd = open(file, O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_RDONLY);
    if (fd < 0) {
        if (errno != ENOENT) return -1;
        *count = 0;
        return 0;
    }
    struct stat st;
    struct quota_record rec;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) || st.st_size != (off_t)sizeof(rec) ||
        read(fd, &rec, sizeof(rec)) != (ssize_t)sizeof(rec)) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    close(fd);
    uint32_t expected = rec.checksum;
    rec.checksum = 0;
    if (rec.magic != HNC_QUOTA_V1 || !rec.count || rec.count > HNC_QUOTA_MAX ||
        !rec.map_id || expected != checksum(&rec)) {
        errno = EINVAL;
        return -1;
    }
    if (current_boot(boot) != 0) return -1;
    if (memcmp(rec.boot_id, boot, sizeof(boot)) != 0 || map_id != rec.map_id) {
        if (unlink(file) != 0) return -1;
        *count = 0;
        return 0;
    }
    for (uint32_t i = 0; i < rec.count; ++i) {
        if (rec.entries[i].ifindex <= 0) { errno = EINVAL; return -1; }
        for (uint32_t j = 0; j < i; ++j) {
            if (rec.entries[j].ifindex == rec.entries[i].ifindex) {
                errno = EINVAL;
                return -1;
            }
        }
    }
    memcpy(entries, rec.entries, rec.count * sizeof(*entries));
    *count = (int)rec.count;
    return 0;
}

int hnc_quota_save(uint32_t map_id, const struct hnc_quota_entry *entries, int count)
{
    char file[PATH_MAX], tmp[PATH_MAX], marker[PATH_MAX];
    if (!map_id || count < 0 || count > HNC_QUOTA_MAX) { errno = EINVAL; return -1; }
    if (run_path(file, "offload_quota.state") != 0) return -1;
    if (!count) return unlink(file) == 0 || errno == ENOENT ? 0 : -1;

    struct quota_record rec = { .magic = HNC_QUOTA_V1, .map_id = map_id, .count = (uint32_t)count };
    if (current_boot(rec.boot_id) != 0 ||
        run_path(tmp, "offload_quota.state.tmp") != 0 ||
        run_path(marker, "offload_guard.ipc") != 0) return -1;
    memcpy(rec.entries, entries, (size_t)count * sizeof(*entries));
    rec.checksum = checksum(&rec);
    /* 先通知守卫，再保存原值。单写者持锁，共用一个临时路径避免崩溃后累积。 */
    int fd = open(marker, O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    if (close(fd) != 0) return -1;
    if (unlink(tmp) != 0 && errno != ENOENT) return -1;
    fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    ssize_t n = write(fd, &rec, sizeof(rec));
    int err = n == (ssize_t)sizeof(rec) ? 0 : (n < 0 ? errno : EIO);
    if (!err && fsync(fd) != 0) err = errno;
    if (close(fd) != 0 && !err) err = errno;
    if (!err && rename(tmp, file) != 0) err = errno;
    if (err) {
        unlink(tmp);
        errno = err;
        return -1;
    }
    return 0;
}
