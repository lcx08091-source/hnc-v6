/* SPDX-License-Identifier: GPL-2.0 */
#ifndef HNC_RUNTIME_FILES_H
#define HNC_RUNTIME_FILES_H

#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* 控制文件必须是有界普通文件，拒绝管道、链接、短读和嵌入的 NUL。 */
static inline int control_text(const char *path, char *buf, size_t cap)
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

static inline const char *runtime_root(void)
{
    const char *root = getenv("HNC_DIR");
    return root && *root ? root : "/data/local/hnc";
}

static inline int same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

#endif
