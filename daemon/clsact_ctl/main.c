/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hnc_clsact_ctl — HNC v5.40.0 Dual-Stack clsact ingress/egress BPF loader & map manager
 *
 * Supports both legacy ip_mark_map (4B IPv4 -> 4B mark) and v5.34+ mac_mark_map
 * (8B padded L2 MAC -> 4B mark) + optional SEC("tc_egress") AOSP tether6 bypass guard.
 *
 * v5.40.0 orthogonal skb->mark bitfield normalization:
 *   - [15:0]  0x0000ffffU : Android netd netId / permission bits (preserved untouched)
 *   - [23:16] 0x00ff0000U : HNC per-device slot mark (0x00800000U | (mid << 16))
 *   - [31:24] 0xff000000U : HNC App/QoS tier marks (preserved untouched)
 *   Inputs in update/sync may pass raw mid (1..99), legacy (0x800000 + mid),
 *   or pre-encoded v5.40.0 orthogonal marks (0x00810000..0x00e30000).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <net/if.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>

#include <linux/bpf.h>
#include <linux/elf.h>
#include <linux/if_ether.h>
#include <linux/netlink.h>
#include <linux/pkt_cls.h>
#include <linux/rtnetlink.h>

#if defined(__NR_bpf)
#  define SYS_BPF_NO __NR_bpf
#elif defined(__aarch64__)
#  define SYS_BPF_NO 280
#elif defined(__arm__)
#  define SYS_BPF_NO 386
#elif defined(__x86_64__)
#  define SYS_BPF_NO 321
#elif defined(__i386__)
#  define SYS_BPF_NO 357
#else
#  error "unknown arch, define SYS_BPF_NO"
#endif

#ifndef HNC_VERSION
#define HNC_VERSION      "dev"
#endif

#define OBJ_PATH_DEFAULT "/data/local/hnc/bin/hnc_clsact.o"
#define PIN_DIR          "/sys/fs/bpf/hnc"
#define MAP_PIN          PIN_DIR "/ip_mark_map"
#define MAC_MAP_PIN      PIN_DIR "/mac_mark_map"
#define STATS_MAP_PIN    PIN_DIR "/dev_stats_map"

#ifndef BPF_MAP_TYPE_ARRAY
#define BPF_MAP_TYPE_ARRAY 2
#endif
#ifndef BPF_MAP_TYPE_PERCPU_ARRAY
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#endif

#define TC_H_CLSACT_HANDLE   0xFFFF0000U
#define TC_H_CLSACT_PARENT   0xFFFFFFF1U
#define TC_H_INGRESS_PARENT  0xFFFFFFF2U
#define TC_H_EGRESS_PARENT   0xFFFFFFF3U
#define HNC_FILTER_PREF      1
#define HNC_FILTER_HANDLE    1
#define HNC_FILTER_KIND      "bpf"
#define HNC_PROG_NAME        "hnc_clsact"
#define HNC_EGRESS_NAME      "hnc_clsact_eg"

#define HNC_MARK_DEV_MASK    0x00ff0000U
#define HNC_MARK_DEV_VALID   0x00800000U
#define HNC_DEV_MARK_DROP    0x00ff0000U
#define HNC_MARK_DROP        0xffffffffU

#ifndef TCA_BPF_FLAG_ACT_DIRECT
#define TCA_BPF_FLAG_ACT_DIRECT 1
#endif

#define HNC_BPF_OBJ_GET_INFO_BY_FD 15

#define R_BPF_64_64       1
#define BPF_PSEUDO_MAP_FD 1
#define BPF_LD_DW_IMM     0x18

#define RC_OK        0
#define RC_IFACE     1
#define RC_BPF       2
#define RC_NETLINK   3
#define RC_USAGE     4
#define RC_MAP       5
#define RC_PARTIAL   8

#define LOGE(...) do { fprintf(stderr, "clsact_ctl: "); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } while (0)
#define LOGI(...) do { fprintf(stderr, "clsact_ctl: "); fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); } while (0)

struct mac_key {
    uint8_t  mac[6];
    uint16_t pad;
};

union bpf_attr_pad {
    union bpf_attr attr;
    char pad[128];
};

static int sys_bpf(int cmd, union bpf_attr_pad *a)
{
    return (int)syscall(SYS_BPF_NO, cmd, a, sizeof(union bpf_attr));
}

struct nl_tc_req {
    struct nlmsghdr n;
    struct tcmsg    t;
    uint8_t         attr_buf[512];
} __attribute__((aligned(NLMSG_ALIGNTO)));

_Static_assert(__builtin_offsetof(struct nl_tc_req, attr_buf) == NLMSG_LENGTH(sizeof(struct tcmsg)),
               "nl_tc_req header/payload offset mismatch");

static int addattr_l(struct nlmsghdr *n, size_t maxlen, int type,
                     const void *data, size_t alen)
{
    size_t off = NLMSG_ALIGN(n->nlmsg_len);
    size_t len = RTA_LENGTH(alen);
    if (off + RTA_ALIGN(len) > maxlen)
        return -1;
    struct rtattr hdr = {
        .rta_len  = (unsigned short)len,
        .rta_type = (unsigned short)type,
    };
    uint8_t *base = (uint8_t *)n;
    memcpy(base + off, &hdr, sizeof(hdr));
    if (alen && data)
        memcpy(base + off + RTA_LENGTH(0), data, alen);
    n->nlmsg_len = (uint32_t)(off + RTA_ALIGN(len));
    return 0;
}

static int addattr_nest(struct nlmsghdr *n, size_t maxlen, int type, size_t *nest_off_out)
{
    size_t off = NLMSG_ALIGN(n->nlmsg_len);
    if (addattr_l(n, maxlen, type, NULL, 0) < 0)
        return -1;
    *nest_off_out = off;
    return 0;
}

static void addattr_nest_end(struct nlmsghdr *n, size_t nest_off)
{
    uint8_t *base = (uint8_t *)n;
    struct rtattr hdr;
    memcpy(&hdr, base + nest_off, sizeof(hdr));
    hdr.rta_len = (unsigned short)(NLMSG_ALIGN(n->nlmsg_len) - nest_off);
    memcpy(base + nest_off, &hdr, sizeof(hdr));
}

static uint32_t g_seq;

/* 只认可完整 dump 中的精确匹配。0 为确认不存在，负数为无权限、响应中断或无法判定。 */
struct tc_attr {
    const uint8_t *ptr;
    size_t len;
};

static int parse_attrs(const uint8_t *buf, size_t len, struct tc_attr *attrs, size_t count)
{
    while (len) {
        struct rtattr a;
        if (len < sizeof(a))
            return -EBADMSG;
        memcpy(&a, buf, sizeof(a));
        if (a.rta_len < RTA_LENGTH(0) || a.rta_len > len)
            return -EBADMSG;
        unsigned type = a.rta_type & NLA_TYPE_MASK;
        if (type > 0 && type < count) {
            attrs[type].ptr = buf + RTA_LENGTH(0);
            attrs[type].len = a.rta_len - RTA_LENGTH(0);
        }
        size_t step = RTA_ALIGN(a.rta_len);
        if (step > len)
            return a.rta_len == len ? 0 : -EBADMSG;
        buf += step;
        len -= step;
    }
    return 0;
}

static int attr_name_eq(const struct tc_attr *attr, const char *name)
{
    return attr->len == strlen(name) + 1 && memcmp(attr->ptr, name, attr->len) == 0;
}

static int match_hnc_object(const struct nl_tc_req *req, const uint8_t *data,
                            size_t len, uint32_t *prog_id)
{
    struct tcmsg t;
    if (len < NLMSG_ALIGN(sizeof(t)))
        return -EBADMSG;
    memcpy(&t, data, sizeof(t));
    if (t.tcm_ifindex != req->t.tcm_ifindex || t.tcm_parent != req->t.tcm_parent)
        return 0;
    int qdisc = req->n.nlmsg_type == RTM_GETQDISC;
    if (qdisc) {
        if (t.tcm_handle != TC_H_CLSACT_HANDLE)
            return 0;
    } else if (t.tcm_handle != HNC_FILTER_HANDLE ||
               t.tcm_info != (((uint32_t)HNC_FILTER_PREF << 16) | htons(ETH_P_ALL))) {
        return 0;
    }

    struct tc_attr a[TCA_MAX + 1] = {{0}};
    int rc = parse_attrs(data + NLMSG_ALIGN(sizeof(t)), len - NLMSG_ALIGN(sizeof(t)), a, TCA_MAX + 1);
    if (rc < 0 || !a[TCA_KIND].ptr)
        return -EBADMSG;
    if (qdisc)
        return attr_name_eq(&a[TCA_KIND], "clsact");
    if (!attr_name_eq(&a[TCA_KIND], HNC_FILTER_KIND))
        return 0;
    if (a[TCA_CHAIN].ptr) {
        uint32_t chain;
        if (a[TCA_CHAIN].len != sizeof(chain))
            return -EBADMSG;
        memcpy(&chain, a[TCA_CHAIN].ptr, sizeof(chain));
        if (chain != 0)
            return 0;
    }
    struct tc_attr opt[TCA_BPF_MAX + 1] = {{0}};
    rc = parse_attrs(a[TCA_OPTIONS].ptr, a[TCA_OPTIONS].len, opt, TCA_BPF_MAX + 1);
    if (rc < 0)
        return rc;
    const char *name = t.tcm_parent == TC_H_INGRESS_PARENT ? HNC_PROG_NAME : HNC_EGRESS_NAME;
    if (!opt[TCA_BPF_NAME].ptr)
        return -ENODATA;
    if (!attr_name_eq(&opt[TCA_BPF_NAME], name))
        return 0;
    uint32_t flags;
    if (opt[TCA_BPF_FLAGS].len != sizeof(flags))
        return -ENODATA;
    memcpy(&flags, opt[TCA_BPF_FLAGS].ptr, sizeof(flags));
    if (!(flags & TCA_BPF_FLAG_ACT_DIRECT))
        return 0;
    if (prog_id && opt[TCA_BPF_ID].ptr) {
        if (opt[TCA_BPF_ID].len != sizeof(*prog_id))
            return -EBADMSG;
        memcpy(prog_id, opt[TCA_BPF_ID].ptr, sizeof(*prog_id));
    }
    return 1;
}

static int rtnl_exchange(int fd, struct nl_tc_req *req, uint32_t *prog_id)
{
    uint8_t buf[65536];
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    struct iovec iov = { .iov_base = req, .iov_len = req->n.nlmsg_len };
    struct msghdr msg = { .msg_name = &sa, .msg_namelen = sizeof(sa),
                          .msg_iov = &iov, .msg_iovlen = 1 };
    struct timeval tv = { .tv_sec = 3 };
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0)
        return -errno;
    ssize_t sent;
    do {
        sent = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0)
        return -errno;
    if ((size_t)sent != iov.iov_len)
        return -EIO;

    const int query = req->n.nlmsg_type == RTM_GETQDISC || req->n.nlmsg_type == RTM_GETTFILTER;
    const int wanted = req->n.nlmsg_type == RTM_GETQDISC ? RTM_NEWQDISC : RTM_NEWTFILTER;
    int found = 0;
    for (int tries = 0; tries < 64; tries++) {
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msg.msg_namelen = sizeof(sa);
        msg.msg_flags = 0;
        ssize_t n;
        do {
            n = recvmsg(fd, &msg, 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0)
            return -errno;
        if (n == 0)
            return -ECONNRESET;
        if ((msg.msg_flags & MSG_TRUNC) || (size_t)n > sizeof(buf))
            return -EMSGSIZE;
        if (msg.msg_namelen != sizeof(sa) || sa.nl_family != AF_NETLINK || sa.nl_pid != 0)
            return -EPROTO;
        size_t rem = (size_t)n;
        for (size_t off = 0; rem; ) {
            struct nlmsghdr h;
            if (rem < sizeof(h))
                return -EBADMSG;
            memcpy(&h, buf + off, sizeof(h));
            if (h.nlmsg_len < NLMSG_HDRLEN || h.nlmsg_len > rem)
                return -EBADMSG;
            const uint8_t *data = buf + off + NLMSG_HDRLEN;
            size_t len = h.nlmsg_len - NLMSG_HDRLEN;
            size_t step = NLMSG_ALIGN(h.nlmsg_len);
            if (step > rem)
                step = rem;
            off += step;
            rem -= step;
            if (h.nlmsg_type == NLMSG_OVERRUN)
                return -ENOBUFS;
            if (h.nlmsg_seq != req->n.nlmsg_seq)
                continue;
            if (h.nlmsg_flags & NLM_F_DUMP_INTR)
                return -EINTR;
            if (h.nlmsg_type == NLMSG_ERROR || h.nlmsg_type == NLMSG_DONE) {
                int err = 0;
                if ((h.nlmsg_type == NLMSG_ERROR && len < sizeof(struct nlmsgerr)) ||
                    (len && len < sizeof(err)))
                    return -EBADMSG;
                if (len)
                    memcpy(&err, data, sizeof(err));
                if (err)
                    return err < 0 && err >= -4095 ? err : -EBADMSG;
                if (query)
                    return h.nlmsg_type == NLMSG_DONE ? found : -ENODATA;
                return h.nlmsg_type == NLMSG_ERROR ? 0 : -EPROTO;
            }
            if (query && h.nlmsg_type == wanted) {
                int rc = match_hnc_object(req, data, len, prog_id);
                if (rc < 0)
                    return rc;
                if (rc == 1)
                    found = 1;
            }
        }
    }
    return -EOVERFLOW;
}

static int tc_object_exists(int fd, unsigned ifindex, uint32_t parent,
                            uint16_t type, uint32_t *prog_id)
{
    if (!ifindex)
        return -ENODEV;
    struct nl_tc_req req = {0};
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(req.t));
    req.n.nlmsg_type  = type;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.n.nlmsg_seq   = ++g_seq;
    req.t.tcm_family  = AF_UNSPEC;
    req.t.tcm_ifindex = (int)ifindex;
    req.t.tcm_parent  = parent;
    return rtnl_exchange(fd, &req, prog_id);
}

static int clsact_qdisc_exists(int nlfd, unsigned ifindex)
{
    return tc_object_exists(nlfd, ifindex, TC_H_CLSACT_PARENT, RTM_GETQDISC, NULL);
}

static int bpf_filter_exists_dir(int nlfd, unsigned ifindex, uint32_t parent)
{
    if (parent != TC_H_INGRESS_PARENT && parent != TC_H_EGRESS_PARENT)
        return -EINVAL;
    return tc_object_exists(nlfd, ifindex, parent, RTM_GETTFILTER, NULL);
}

static int rtnl_open(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0) {
        LOGE("socket(AF_NETLINK): %s", strerror(errno));
        return -1;
    }
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        LOGE("bind(AF_NETLINK): %s", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int clsact_qdisc_ensure(int nlfd, unsigned ifindex)
{
    int existing = clsact_qdisc_exists(nlfd, ifindex);
    if (existing)
        return existing < 0 ? existing : 0;
    struct nl_tc_req req;
    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(req.t));
    req.n.nlmsg_type  = RTM_NEWQDISC;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    req.n.nlmsg_seq   = ++g_seq;
    req.t.tcm_family  = AF_UNSPEC;
    req.t.tcm_ifindex = (int)ifindex;
    req.t.tcm_parent  = TC_H_CLSACT_PARENT;
    req.t.tcm_handle  = TC_H_CLSACT_HANDLE;

    if (addattr_l(&req.n, sizeof(req), TCA_KIND, "clsact", strlen("clsact") + 1) < 0)
        return -EMSGSIZE;

    int rc = rtnl_exchange(nlfd, &req, NULL);
    if (rc == 0 || rc == -EEXIST) {
        int qd = clsact_qdisc_exists(nlfd, ifindex);
        rc = qd == 1 ? 0 : qd < 0 ? qd : -EEXIST;
    }
    if (rc == 0)
        LOGI("clsact qdisc present/added (ifindex=%u)", ifindex);
    else
        LOGE("clsact qdisc add: %s", strerror(-rc));
    return rc;
}

static int bpf_filter_attach_dir(int nlfd, unsigned ifindex, uint32_t parent,
                                 int prog_fd, const char *prog_name)
{
    struct nl_tc_req req;
    size_t opt_off = 0;

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(req.t));
    req.n.nlmsg_type  = RTM_NEWTFILTER;
    /* 同一优先级可能已有其他模块的过滤器，仅替换已核验的 HNC 条目。 */
    int owned = bpf_filter_exists_dir(nlfd, ifindex, parent);
    if (owned < 0)
        return owned;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
                        (owned == 1 ? NLM_F_REPLACE : NLM_F_CREATE | NLM_F_EXCL);
    req.n.nlmsg_seq   = ++g_seq;
    req.t.tcm_family  = AF_UNSPEC;
    req.t.tcm_ifindex = (int)ifindex;
    req.t.tcm_parent  = parent;
    req.t.tcm_info    = ((uint32_t)HNC_FILTER_PREF << 16) | htons(ETH_P_ALL);
    req.t.tcm_handle  = HNC_FILTER_HANDLE;

    if (addattr_l(&req.n, sizeof(req), TCA_KIND, HNC_FILTER_KIND,
                  strlen(HNC_FILTER_KIND) + 1) < 0)
        return -EMSGSIZE;

    if (addattr_nest(&req.n, sizeof(req), TCA_OPTIONS, &opt_off) < 0)
        return -EMSGSIZE;
    uint32_t fd32 = (uint32_t)prog_fd;
    if (addattr_l(&req.n, sizeof(req), TCA_BPF_FD, &fd32, sizeof(fd32)) < 0)
        return -EMSGSIZE;
    if (addattr_l(&req.n, sizeof(req), TCA_BPF_NAME, prog_name,
                  strlen(prog_name) + 1) < 0)
        return -EMSGSIZE;
    uint32_t flags = TCA_BPF_FLAG_ACT_DIRECT;
    if (addattr_l(&req.n, sizeof(req), TCA_BPF_FLAGS, &flags, sizeof(flags)) < 0)
        return -EMSGSIZE;
    addattr_nest_end(&req.n, opt_off);

    int rc = rtnl_exchange(nlfd, &req, NULL);
    if (rc == 0) {
        int fl = bpf_filter_exists_dir(nlfd, ifindex, parent);
        rc = fl == 1 ? 0 : fl < 0 ? fl : -EIO;
    }
    if (rc == 0)
        LOGI("bpf filter (%s) attached at parent=0x%x pref=%d (fd=%d)",
             prog_name, parent, HNC_FILTER_PREF, prog_fd);
    else
        LOGE("bpf filter (%s) attach: %s", prog_name, strerror(-rc));
    return rc;
}

static int bpf_filter_detach_dir(int nlfd, unsigned ifindex, uint32_t parent)
{
    int owned = bpf_filter_exists_dir(nlfd, ifindex, parent);
    if (owned != 1)
        return owned;
    struct nl_tc_req req;
    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(req.t));
    req.n.nlmsg_type  = RTM_DELTFILTER;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    req.n.nlmsg_seq   = ++g_seq;
    req.t.tcm_family  = AF_UNSPEC;
    req.t.tcm_ifindex = (int)ifindex;
    req.t.tcm_parent  = parent;
    req.t.tcm_info    = ((uint32_t)HNC_FILTER_PREF << 16) | htons(ETH_P_ALL);
    req.t.tcm_handle  = HNC_FILTER_HANDLE;
    if (addattr_l(&req.n, sizeof(req), TCA_KIND, HNC_FILTER_KIND,
                  strlen(HNC_FILTER_KIND) + 1) < 0)
        return -EMSGSIZE;
    int rc = rtnl_exchange(nlfd, &req, NULL);
    if (rc < 0 && rc != -ENOENT)
        return rc;
    int present = bpf_filter_exists_dir(nlfd, ifindex, parent);
    return present == 1 ? -EBUSY : present;
}

/* ── Mini ELF Loader (Overflow & Alignment Hardened) ─────────────────── */

struct elf_ctx {
    uint8_t    *data;
    size_t      size;
    Elf64_Ehdr  eh;
    Elf64_Shdr *sh;
    const char *shstr;
    size_t      shstr_sz;
};

static int sh_type_needs_data(uint32_t t)
{
    return t != 0 && t != 8;
}

static int range_valid(uint64_t off, uint64_t len, size_t total)
{
    return off <= total && len <= total - (size_t)off;
}

static void elf_free(struct elf_ctx *c)
{
    if (!c)
        return;
    free(c->sh);
    free(c->data);
    memset(c, 0, sizeof(*c));
}

static int elf_load(struct elf_ctx *c, const char *path)
{
    memset(c, 0, sizeof(*c));
    FILE *f = fopen(path, "rbe");
    if (!f) {
        LOGE("open %s: %s", path, strerror(errno));
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long sz = ftell(f);
    if (sz < (long)sizeof(Elf64_Ehdr) || sz > (4L << 20) || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        LOGE("bad obj size %ld", sz);
        return -1;
    }
    c->data = malloc((size_t)sz);
    if (!c->data) {
        fclose(f);
        return -1;
    }
    c->size = (size_t)sz;
    if (fread(c->data, 1, c->size, f) != c->size) {
        fclose(f);
        free(c->data);
        c->data = NULL;
        LOGE("read %s failed", path);
        return -1;
    }
    fclose(f);

    memcpy(&c->eh, c->data, sizeof(c->eh));
    if (memcmp(c->eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        c->eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        c->eh.e_machine != EM_BPF) {
        LOGE("not an eBPF ELF object: %s", path);
        free(c->data);
        c->data = NULL;
        return -1;
    }
    uint64_t sh_bytes = (uint64_t)c->eh.e_shnum * sizeof(Elf64_Shdr);
    if (c->eh.e_shoff == 0 || c->eh.e_shnum == 0 ||
        c->eh.e_shentsize != sizeof(Elf64_Shdr) ||
        c->eh.e_shstrndx >= c->eh.e_shnum ||
        !range_valid(c->eh.e_shoff, sh_bytes, c->size)) {
        LOGE("bad section table");
        elf_free(c);
        return -1;
    }
    /* llvm-strip -g 剥离 DWARF 后可能重排 e_shoff 至 4 字节边界; 独立对齐拷贝避免误拒与 32 位 ARM SIGBUS */
    c->sh = malloc((size_t)sh_bytes);
    if (!c->sh) {
        elf_free(c);
        return -1;
    }
    memcpy(c->sh, c->data + c->eh.e_shoff, (size_t)sh_bytes);
    Elf64_Shdr *shstr_sh = &c->sh[c->eh.e_shstrndx];
    if (shstr_sh->sh_size == 0 ||
        !range_valid(shstr_sh->sh_offset, shstr_sh->sh_size, c->size)) {
        elf_free(c);
        return -1;
    }
    c->shstr    = (const char *)(c->data + shstr_sh->sh_offset);
    c->shstr_sz = (size_t)shstr_sh->sh_size;
    if (c->shstr[c->shstr_sz - 1] != '\0') {
        LOGE("unterminated shstrtab");
        elf_free(c);
        return -1;
    }
    for (int i = 0; i < c->eh.e_shnum; i++) {
        uint64_t so = c->sh[i].sh_offset, ss = c->sh[i].sh_size;
        if (c->sh[i].sh_name >= c->shstr_sz ||
            (sh_type_needs_data(c->sh[i].sh_type) && !range_valid(so, ss, c->size))) {
            LOGE("section %d out of bounds", i);
            elf_free(c);
            return -1;
        }
    }
    return 0;
}

static int sec_index(struct elf_ctx *c, const char *name)
{
    for (int i = 0; i < c->eh.e_shnum; i++) {
        if (c->sh[i].sh_name >= c->shstr_sz)
            continue;
        const char *n = c->shstr + c->sh[i].sh_name;
        if (strcmp(n, name) == 0)
            return i;
    }
    return -1;
}

static int get_sym_strtab(struct elf_ctx *c, int symi,
                          const uint8_t **out_sym_base, size_t *out_nsym,
                          const char **out_str, size_t *out_strsz)
{
    if (symi < 0 || symi >= c->eh.e_shnum)
        return -1;
    Elf64_Shdr *symsh = &c->sh[symi];
    if (symsh->sh_type != SHT_SYMTAB || symsh->sh_link >= (uint32_t)c->eh.e_shnum)
        return -1;
    Elf64_Shdr *strsh = &c->sh[symsh->sh_link];
    if (strsh->sh_type != SHT_STRTAB || strsh->sh_size == 0)
        return -1;
    const char *str = (const char *)(c->data + strsh->sh_offset);
    if (str[strsh->sh_size - 1] != '\0')
        return -1;
    *out_sym_base = c->data + symsh->sh_offset;
    *out_nsym     = (size_t)(symsh->sh_size / sizeof(Elf64_Sym));
    *out_str      = str;
    *out_strsz    = (size_t)strsh->sh_size;
    return 0;
}

static int create_named_map(struct elf_ctx *c, const char *want_sym,
                            uint32_t want_type, uint32_t want_ksz, uint32_t want_vsz,
                            int optional, uint32_t *out_actual_type)
{
    int mi = sec_index(c, "maps");
    if (mi < 0) {
        LOGE("no 'maps' section");
        return -1;
    }
    int symi = -1;
    for (int i = 0; i < c->eh.e_shnum; i++)
        if (c->sh[i].sh_type == SHT_SYMTAB) { symi = i; break; }

    const uint8_t *sym_base = NULL;
    const char *str = NULL;
    size_t nsym = 0, strsz = 0;
    if (get_sym_strtab(c, symi, &sym_base, &nsym, &str, &strsz) < 0) {
        LOGE("invalid symtab/strtab");
        return -1;
    }

    for (size_t k = 0; k < nsym; k++) {
        Elf64_Sym sym;
        memcpy(&sym, sym_base + k * sizeof(Elf64_Sym), sizeof(sym));
        if (sym.st_shndx != (uint16_t)mi || sym.st_name == 0 || sym.st_name >= strsz)
            continue;
        const char *name = str + sym.st_name;
        if (strcmp(name, want_sym) != 0)
            continue;
        if (!range_valid(sym.st_value, 5 * sizeof(uint32_t), (size_t)c->sh[mi].sh_size)) {
            LOGE("map def %s out of bounds", want_sym);
            return -1;
        }
        uint32_t d[5] = {0};
        memcpy(d, c->data + c->sh[mi].sh_offset + sym.st_value, sizeof(d));
        union bpf_attr_pad a;
        memset(&a, 0, sizeof(a));
        a.attr.map_type    = d[0];
        a.attr.key_size    = d[1];
        a.attr.value_size  = d[2];
        a.attr.max_entries = d[3];
        a.attr.map_flags   = d[4];
        if (a.attr.map_type != want_type ||
            a.attr.key_size != want_ksz || a.attr.value_size != want_vsz) {
            LOGE("unexpected map def %s: type=%u key=%u val=%u (want type=%u key=%u val=%u)",
                 want_sym, d[0], d[1], d[2], want_type, want_ksz, want_vsz);
            return -1;
        }
        int fd = sys_bpf(BPF_MAP_CREATE, &a);
        if (fd < 0 && want_type == BPF_MAP_TYPE_PERCPU_ARRAY &&
            (errno == EINVAL || errno == EPERM || errno == ENOTSUP)) {
            a.attr.map_type = BPF_MAP_TYPE_ARRAY;
            fd = sys_bpf(BPF_MAP_CREATE, &a);
        }
        if (fd < 0)
            LOGE("BPF_MAP_CREATE(%s): %s", want_sym, strerror(errno));
        else if (out_actual_type)
            *out_actual_type = a.attr.map_type;
        return fd;
    }
    if (!optional)
        LOGE("symbol %s not found in maps section", want_sym);
    return -2; /* -2 = symbol absent */
}

static int load_prog_sec(struct elf_ctx *c, const char *sec_name,
                         int ip_map_fd, int mac_map_fd, int stats_map_fd, int optional)
{
    int pi = sec_index(c, sec_name);
    if (pi < 0) {
        if (!optional)
            LOGE("no '%s' section", sec_name);
        return -1;
    }
    size_t insnsz = (size_t)c->sh[pi].sh_size;
    if (insnsz == 0 || insnsz % 8 != 0) {
        LOGE("bad %s section size %zu", sec_name, insnsz);
        return -1;
    }
    size_t ninsn = insnsz / 8;
    uint64_t *insns = malloc(insnsz);
    if (!insns)
        return -1;
    memcpy(insns, c->data + c->sh[pi].sh_offset, insnsz);

    for (int i = 0; i < c->eh.e_shnum; i++) {
        if (c->sh[i].sh_type != SHT_REL || c->sh[i].sh_info != (uint32_t)pi)
            continue;
        const uint8_t *sym_base = NULL;
        const char *str = NULL;
        size_t nsym = 0, strsz = 0;
        if (get_sym_strtab(c, (int)c->sh[i].sh_link, &sym_base, &nsym, &str, &strsz) < 0) {
            LOGE("bad reloc symtab for %s", sec_name);
            free(insns);
            return -1;
        }
        const uint8_t *rel_base = c->data + c->sh[i].sh_offset;
        size_t nrel = (size_t)(c->sh[i].sh_size / sizeof(Elf64_Rel));
        for (size_t k = 0; k < nrel; k++) {
            Elf64_Rel rel;
            memcpy(&rel, rel_base + k * sizeof(Elf64_Rel), sizeof(rel));
            uint32_t sym_idx = (uint32_t)ELF64_R_SYM(rel.r_info);
            uint32_t typ     = (uint32_t)ELF64_R_TYPE(rel.r_info);
            if (typ != R_BPF_64_64 || (rel.r_offset % 8ULL) != 0ULL ||
                rel.r_offset >= (uint64_t)insnsz ||
                ((uint64_t)insnsz - rel.r_offset) < 16ULL ||
                sym_idx >= nsym) {
                LOGE("unsupported or out-of-bounds relocation (type=%u sym=%u) in %s",
                     typ, sym_idx, sec_name);
                free(insns);
                return -1;
            }
            size_t insn_idx = (size_t)(rel.r_offset / 8ULL);
            Elf64_Sym sym;
            memcpy(&sym, sym_base + (size_t)sym_idx * sizeof(Elf64_Sym), sizeof(sym));
            if (sym.st_name >= strsz) {
                free(insns);
                return -1;
            }
            const char *sname = str + sym.st_name;
            int target_fd = -1;
            if (strcmp(sname, "ip_mark_map") == 0)
                target_fd = ip_map_fd;
            else if (strcmp(sname, "mac_mark_map") == 0)
                target_fd = mac_map_fd;
            else if (strcmp(sname, "dev_stats_map") == 0)
                target_fd = stats_map_fd;
            if (target_fd < 0) {
                LOGE("unresolved map symbol '%s' in %s", sname, sec_name);
                free(insns);
                return -1;
            }
            uint32_t w0[2], w1[2];
            memcpy(w0, &insns[insn_idx], sizeof(w0));
            memcpy(w1, &insns[insn_idx + 1], sizeof(w1));
            w0[0] = (w0[0] & 0xFFFF0F00u) | BPF_LD_DW_IMM | (BPF_PSEUDO_MAP_FD << 12);
            w0[1] = (uint32_t)target_fd;
            w1[1] = 0;
            memcpy(&insns[insn_idx], w0, sizeof(w0));
            memcpy(&insns[insn_idx + 1], w1, sizeof(w1));
        }
    }

    /* Two-phase BPF_PROG_LOAD: load silently first (log_level=0) so Linux 6.1 GKI
     * does not fail valid programs with -ENOSPC when verbose verifier logs exceed 64KB. */
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
    a.attr.insns     = (uint64_t)(uintptr_t)insns;
    a.attr.insn_cnt  = (uint32_t)ninsn;
    a.attr.license   = (uint64_t)(uintptr_t)"GPL";
    a.attr.log_level = 0;
    a.attr.log_buf   = 0;
    a.attr.log_size  = 0;

    int fd = sys_bpf(BPF_PROG_LOAD, &a);
    if (fd < 0) {
        int load_errno = errno;
        const size_t log_cap = 512U * 1024U;
        char *logbuf = calloc(1, log_cap);
        if (logbuf) {
            memset(&a, 0, sizeof(a));
            a.attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
            a.attr.insns     = (uint64_t)(uintptr_t)insns;
            a.attr.insn_cnt  = (uint32_t)ninsn;
            a.attr.license   = (uint64_t)(uintptr_t)"GPL";
            a.attr.log_buf   = (uint64_t)(uintptr_t)logbuf;
            a.attr.log_size  = (uint32_t)log_cap;
            a.attr.log_level = 1;
            int retry_fd = sys_bpf(BPF_PROG_LOAD, &a);
            if (retry_fd >= 0) {
                free(logbuf);
                free(insns);
                return retry_fd;
            }
            logbuf[log_cap - 1] = '\0';
        }
        LOGE("BPF_PROG_LOAD(%s): %s", sec_name, strerror(load_errno));
        if (logbuf && logbuf[0])
            fprintf(stderr, "--- verifier log (%s) ---\n%s--------------------\n",
                    sec_name, logbuf);
        free(logbuf);
        errno = load_errno;
    }
    free(insns);
    return fd;
}

/* ── Pin / Map Helpers ───────────────────────────────────────────────── */

static int ensure_pin_dir(void)
{
    if (mkdir(PIN_DIR, 0700) == 0)
        return 0;
    struct stat st;
    if (errno == EEXIST && lstat(PIN_DIR, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid())
        return 0;
    LOGE("mkdir %s: %s", PIN_DIR, strerror(errno));
    return -1;
}

static int bpf_map_get_info_by_fd(int fd, struct bpf_map_info *info)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    memset(info, 0, sizeof(*info));
    a.attr.info.bpf_fd   = (uint32_t)fd;
    a.attr.info.info_len = (uint32_t)sizeof(*info);
    a.attr.info.info     = (uint64_t)(uintptr_t)info;
    return sys_bpf(HNC_BPF_OBJ_GET_INFO_BY_FD, &a);
}

/* 仅把本模块的固定 pin 路径和匹配的 map ABI 视作可管理对象。
 * 未获取 map 信息时不能按经验长度将内核键或值复制到栈。 */
static int hnc_map_schema(const char *path, const struct bpf_map_info *i)
{
    if (!i->id)
        return 0;
    if (!strcmp(path, STATS_MAP_PIN))
        return (i->type == BPF_MAP_TYPE_PERCPU_ARRAY || i->type == BPF_MAP_TYPE_ARRAY) &&
               i->key_size == 4U && i->value_size == 24U && i->max_entries == 128U;
    if (!strcmp(path, MAP_PIN) || !strcmp(path, MAC_MAP_PIN))
        return i->type == BPF_MAP_TYPE_HASH && i->value_size == 4U && i->max_entries == 256U &&
               i->key_size == (!strcmp(path, MAP_PIN) ? 4U : sizeof(struct mac_key));
    return 0;
}

static int open_pinned_path(const char *pin_path, int quiet)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.pathname = (uint64_t)(uintptr_t)pin_path;
    int fd = sys_bpf(BPF_OBJ_GET, &a);
    if (fd >= 0 && (!strcmp(pin_path, MAP_PIN) || !strcmp(pin_path, MAC_MAP_PIN) ||
                    !strcmp(pin_path, STATS_MAP_PIN))) {
        struct bpf_map_info info;
        int rc = bpf_map_get_info_by_fd(fd, &info);
        if (rc < 0 || !hnc_map_schema(pin_path, &info)) {
            int e = rc < 0 ? errno : EPROTO;
            close(fd);
            errno = e;
            fd = -1;
        }
    }
    if (fd < 0 && !quiet) {
        int e = errno;
        LOGE("BPF_OBJ_GET %s: %s", pin_path, strerror(e));
        errno = e;
    }
    return fd;
}

static int get_or_pin_map(int new_fd, const char *pin_path,
                          uint32_t want_type, uint32_t want_ksz, uint32_t want_vsz,
                          int *was_existing)
{
    *was_existing = 0;
    if (new_fd < 0)
        return -1;
    int old = open_pinned_path(pin_path, 1);
    if (old >= 0) {
        struct bpf_map_info info;
        close(new_fd);
        if (bpf_map_get_info_by_fd(old, &info) == 0 &&
            info.type == want_type && info.key_size == want_ksz && info.value_size == want_vsz) {
            *was_existing = 1;
            return old;
        }
        LOGE("unchanged incompatible pin %s", pin_path);
        close(old);
        return -1;
    }
    struct bpf_map_info fresh;
    if (errno != ENOENT || bpf_map_get_info_by_fd(new_fd, &fresh) != 0 ||
        !hnc_map_schema(pin_path, &fresh) || ensure_pin_dir() < 0) {
        LOGE("cannot safely create pin %s", pin_path);
        close(new_fd);
        return -1;
    }
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.pathname = (uint64_t)(uintptr_t)pin_path;
    a.attr.bpf_fd   = (uint32_t)new_fd;
    if (sys_bpf(BPF_OBJ_PIN, &a) < 0) {
        LOGE("BPF_OBJ_PIN %s: %s", pin_path, strerror(errno));
        close(new_fd);
        return -1;
    }
    return new_fd;
}

static int unpin_map(const char *path, int expected_fd)
{
    int fd = open_pinned_path(path, 1);
    if (fd < 0) {
        /* 没有 BPF 系统调用的机型也能幂等清理确认不存在的 pin。 */
        if (errno == ENOENT)
            return 0;
        struct stat st;
        return lstat(path, &st) < 0 && errno == ENOENT ? 0 : -1;
    }
    struct bpf_map_info current, old;
    int valid = bpf_map_get_info_by_fd(fd, &current) == 0 && hnc_map_schema(path, &current);
    if (expected_fd >= 0) {
        valid = valid && bpf_map_get_info_by_fd(expected_fd, &old) == 0 && old.id == current.id;
    }
    int ok = valid && (unlink(path) == 0 || errno == ENOENT);
    close(fd);
    return ok ? 0 : -1;
}

static int parse_mac_key(const char *s, struct mac_key *out)
{
    if (!s || strlen(s) != 17)
        return -1;
    for (int i = 0; i < 17; i++)
        if ((i % 3 == 2) ? s[i] != ':' : !isxdigit((unsigned char)s[i]))
            return -1;
    unsigned int b[6];
    char tail = 0;
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &tail) != 6)
        return -1;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < 6; i++) {
        if (b[i] > 0xffU)
            return -1;
        out->mac[i] = (uint8_t)b[i];
    }
    return 0;
}

/*
 * 32/64-bit safe mark parser & v5.40.0 orthogonal [23:16] bitfield normalizer:
 *   - Uses strtoull + 0xffffffffULL (zero tautological-compare warnings on 32-bit armv7a).
 *   - Raw slot IDs mid (1..99, up to 126)        -> 0x00800000U | (mid << 16)
 *   - Legacy marks (0x800000 + mid, 1..126)      -> 0x00800000U | (mid << 16)
 *   - Pre-encoded [23:16] (0x00810000..0x00fe0000, incl. 0x00810000..0x00e30000) -> preserved
 *   - Hard drop sentinel 0xffffffffU             -> preserved
 *   - Zero (0)                                   -> preserved only if allow_zero != 0
 */
static int parse_and_normalize_mark(const char *markstr, int allow_zero, uint32_t *out)
{
    if (!markstr || !out)
        return -1;
    while (isspace((unsigned char)*markstr))
        markstr++;
    if (*markstr == '\0' || *markstr == '-' || *markstr == '+')
        return -1;

    char *endp = NULL;
    errno = 0;
    unsigned long long raw_ull = strtoull(markstr, &endp, 0);
    if (errno != 0 || endp == markstr || *endp != '\0' || raw_ull > 0xffffffffULL)
        return -1;

    uint32_t raw = (uint32_t)raw_ull;
    if (raw == 0U) {
        if (!allow_zero)
            return -1;
        *out = 0U;
        return 0;
    }
    if (raw == HNC_MARK_DROP || raw == HNC_DEV_MARK_DROP) {
        *out = HNC_DEV_MARK_DROP;
        return 0;
    }
    if (raw >= 1U && raw <= 126U) {
        *out = HNC_MARK_DEV_VALID | (raw << 16);
        return 0;
    }
    if (raw >= (HNC_MARK_DEV_VALID + 1U) && raw <= (HNC_MARK_DEV_VALID + 126U)) {
        uint32_t mid = raw - HNC_MARK_DEV_VALID;
        *out = HNC_MARK_DEV_VALID | (mid << 16);
        return 0;
    }
    if ((raw & HNC_MARK_DEV_VALID) != 0U &&
        (raw & 0x007f0000U) != 0U &&
        (raw & ~HNC_MARK_DEV_MASK) == 0U) {
        *out = raw;
        return 0;
    }
    /* Composite mark carrying valid [23:16] device bits: strip non-[23:16] bits */
    if ((raw & HNC_MARK_DEV_VALID) != 0U && (raw & 0x007f0000U) != 0U) {
        *out = raw & HNC_MARK_DEV_MASK;
        return 0;
    }
    return -1;
}

static int bpf_map_elem_update(int map_fd, const void *key, uint32_t mark)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.map_fd = (uint32_t)map_fd;
    a.attr.key    = (uint64_t)(uintptr_t)key;
    a.attr.value  = (uint64_t)(uintptr_t)&mark;
    a.attr.flags  = 0;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0 ? -errno : 0;
}

static int bpf_map_get_next_any(int fd, const void *key, void *next_key)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.map_fd   = (uint32_t)fd;
    a.attr.key      = key ? (uint64_t)(uintptr_t)key : 0ULL;
    a.attr.next_key = (uint64_t)(uintptr_t)next_key;
    return sys_bpf(BPF_MAP_GET_NEXT_KEY, &a) < 0 ? -errno : 0;
}

static int bpf_map_delete_any(int fd, const void *key)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.map_fd = (uint32_t)fd;
    a.attr.key    = (uint64_t)(uintptr_t)key;
    return sys_bpf(BPF_MAP_DELETE_ELEM, &a) < 0 ? -errno : 0;
}

static int bpf_map_lookup_any(int fd, const void *key, void *val)
{
    union bpf_attr_pad a;
    memset(&a, 0, sizeof(a));
    a.attr.map_fd = (uint32_t)fd;
    a.attr.key    = (uint64_t)(uintptr_t)key;
    a.attr.value  = (uint64_t)(uintptr_t)val;
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0 ? -errno : 0;
}

#define HNC_CHECK_MAX_KEY_SZ 256U
#define HNC_CHECK_MAX_ITERS  65536U

/* Traverse a pinned kernel BPF map via BPF_MAP_GET_NEXT_KEY (or non-zero slot
 * scan for small ARRAY policy maps) to obtain real live entry counts.
 * Returns >= 0 entry count on success, or -1 if the map cannot be read. */
static int count_pinned_map_by_id(const char *pin_path, int *opened_out, uint32_t *id_out)
{
    if (opened_out)
        *opened_out = 0;
    int fd = open_pinned_path(pin_path, 1);
    if (fd < 0) {
        if (opened_out && errno != ENOENT)
            *opened_out = -1;
        return -1;
    }
    if (opened_out)
        *opened_out = 1;

    struct bpf_map_info info;
    uint32_t ksz = 0;
    uint32_t max_iters = 4096U;
    if (bpf_map_get_info_by_fd(fd, &info) == 0) {
        if (id_out)
            *id_out = info.id;
        if (info.type == BPF_MAP_TYPE_ARRAY) {
            if (info.key_size != 4U || info.value_size == 0U ||
                info.value_size > 64U || info.max_entries > 4096U) {
                close(fd);
                return -1;
            }
            uint8_t val_buf[64];
            int nz = 0;
            for (uint32_t idx = 0U; idx < info.max_entries; idx++) {
                memset(val_buf, 0, sizeof(val_buf));
                if (bpf_map_lookup_any(fd, &idx, val_buf) != 0) {
                    close(fd);
                    return -1;
                }
                for (uint32_t b = 0U; b < info.value_size; b++) {
                    if (val_buf[b] != 0U) {
                        nz++;
                        break;
                    }
                }
            }
            close(fd);
            return nz;
        }
        if (info.type == BPF_MAP_TYPE_PERCPU_ARRAY) {
            close(fd);
            return -1;
        }
        if (info.key_size == 0U || info.key_size > HNC_CHECK_MAX_KEY_SZ) {
            close(fd);
            return -1;
        }
        ksz = info.key_size;
        if (info.max_entries > 0U && info.max_entries <= 32768U)
            max_iters = info.max_entries * 2U + 64U;
        else
            max_iters = HNC_CHECK_MAX_ITERS;
    } else {
        close(fd);
        return -1;
    }

    uint8_t cur_key[HNC_CHECK_MAX_KEY_SZ];
    uint8_t next_key[HNC_CHECK_MAX_KEY_SZ];
    memset(cur_key, 0, sizeof(cur_key));
    memset(next_key, 0, sizeof(next_key));

    int rc = bpf_map_get_next_any(fd, NULL, cur_key);
    if (rc == -ENOENT) {
        close(fd);
        return 0;
    }
    if (rc < 0) {
        close(fd);
        return -1;
    }

    int count = 1;
    for (uint32_t iter = 1U; iter < max_iters; iter++) {
        rc = bpf_map_get_next_any(fd, cur_key, next_key);
        if (rc == -ENOENT)
            break;
        if (rc < 0) {
            close(fd);
            return -1;
        }
        count++;
        memcpy(cur_key, next_key, ksz);
    }
    close(fd);
    return rc == -ENOENT && (uint32_t)count <= info.max_entries ? count : -1;
}

static int count_pinned_map_entries(const char *pin_path, int *opened_out)
{
    return count_pinned_map_by_id(pin_path, opened_out, NULL);
}

static int count_first_readable_map(const char *const *paths, size_t npaths,
                                    int *any_present_out)
{
    for (size_t i = 0U; i < npaths; i++) {
        struct stat st;
        if (any_present_out && stat(paths[i], &st) == 0)
            *any_present_out = 1;
        int opened = 0;
        int cnt = count_pinned_map_entries(paths[i], &opened);
        if (opened == 1 && any_present_out)
            *any_present_out = 1;
        if (cnt >= 0)
            return cnt;
    }
    return -1;
}

/* The adapter mutates only the canonical pin. A legacy map may be
 * displayed by full diagnostics when the canonical path is absent, but
 * never proves suppression of the current adapter's traffic. */
#define HNC_TETHER_LIMIT_PIN "/sys/fs/bpf/tethering/map_offload_tether_limit_map"
static void probe_tether_limit_state(int *present_out, int *readable_out,
                                     int *entries_out, int *nonzero_out,
                                     int canonical_only)
{
    *readable_out = *entries_out = *nonzero_out = 0;
    const char *path = HNC_TETHER_LIMIT_PIN;
    int fd = open_pinned_path(path, 1);
    if (fd < 0 && errno == ENOENT && !canonical_only) {
        path = "/sys/fs/bpf/tether_limit_map";
        fd = open_pinned_path(path, 1);
    }
    if (fd < 0)
        return;
    *present_out = 1;
    struct bpf_map_info info;
    if (bpf_map_get_info_by_fd(fd, &info) || !info.id ||
        (info.type != BPF_MAP_TYPE_HASH && info.type != BPF_MAP_TYPE_LRU_HASH) ||
        info.key_size != sizeof(uint32_t) || info.value_size != sizeof(uint64_t)) {
        close(fd);
        return;
    }

    uint32_t keys[256];
    int count = 0, nonzero = 0, complete = 0;
    for (;;) {
        uint32_t next;
        int rc = bpf_map_get_next_any(fd, count ? &keys[count - 1] : NULL, &next);
        if (rc == -ENOENT) {
            complete = 1;
            break;
        }
        if (rc || count >= (int)(sizeof(keys) / sizeof(keys[0])))
            break;
        /* A deleted cursor restarts HASH iteration. Partial or repeated
         * samples must not count as evidence of suppression. */
        for (int i = 0; i < count; ++i) {
            if (keys[i] == next) {
                close(fd);
                return;
            }
        }
        uint64_t quota;
        if (bpf_map_lookup_any(fd, &next, &quota))
            break;
        keys[count++] = next;
        nonzero += quota != 0;
    }
    close(fd);
    if (!complete)
        return;
    fd = open_pinned_path(path, 1);
    if (fd < 0)
        return;
    struct bpf_map_info current;
    if (!bpf_map_get_info_by_fd(fd, &current) && current.id == info.id) {
        *readable_out = 1;
        *entries_out = count;
        *nonzero_out = nonzero;
    }
    close(fd);
}

static void json_escape_str(const char *src, char *dst, size_t cap)
{
    size_t j = 0;
    if (cap == 0)
        return;
    for (size_t i = 0; src[i] && j + 1 < cap; i++) {
        unsigned char ch = (unsigned char)src[i];
        if (ch == '"' || ch == '\\') {
            if (j + 2 >= cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)ch;
        } else if (ch >= 0x20 && ch < 0x7f) {
            dst[j++] = (char)ch;
        }
    }
    dst[j] = '\0';
}

/* ── Subcommands ─────────────────────────────────────────────────────── */

#ifndef ARPHRD_ETHER
#define ARPHRD_ETHER 1
#endif

static int verify_ether_iface(const char *iface)
{
    if (!iface || iface[0] == '\0' || iface[0] == '.' ||
        strchr(iface, '/') != NULL || strstr(iface, "..") != NULL) {
        LOGE("invalid iface name: %s", iface ? iface : "(null)");
        return -1;
    }

    char path[128];
    int n = snprintf(path, sizeof(path), "/sys/class/net/%s/type", iface);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        LOGE("iface path too long: %s", iface);
        return -1;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == EACCES || errno == EPERM) {
            int sfd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (sfd >= 0) {
                struct ifreq ifr;
                memset(&ifr, 0, sizeof(ifr));
                snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%.*s", IFNAMSIZ - 1, iface);
                int irc = ioctl(sfd, SIOCGIFHWADDR, &ifr);
                close(sfd);
                if (irc == 0) {
                    unsigned int hwtype = (unsigned int)(unsigned short)ifr.ifr_hwaddr.sa_family;
                    if (hwtype != (unsigned int)ARPHRD_ETHER) {
                        LOGE("iface %s rejected: link type=%u is not ARPHRD_ETHER (%d)",
                             iface, hwtype, ARPHRD_ETHER);
                        return -1;
                    }
                    return 0;
                }
            }
        }
        LOGE("open %s: %s", path, strerror(errno));
        return -1;
    }

    char buf[32];
    ssize_t r = read(fd, buf, sizeof(buf) - 1U);
    close(fd);
    if (r <= 0) {
        LOGE("read %s failed", path);
        return -1;
    }
    buf[r] = '\0';

    char *endp = NULL;
    errno = 0;
    long arphrd = strtol(buf, &endp, 0);
    if (errno != 0 || endp == buf) {
        LOGE("parse %s failed", path);
        return -1;
    }
    while (*endp && isspace((unsigned char)*endp))
        endp++;
    if (*endp != '\0' || arphrd != (long)ARPHRD_ETHER) {
        LOGE("iface %s rejected: link type=%ld is not ARPHRD_ETHER (%d)",
             iface, arphrd, ARPHRD_ETHER);
        return -1;
    }
    return 0;
}

static int egress_state_path(const char *iface, char *out, size_t cap)
{
    if (!iface || iface[0] == '\0' || iface[0] == '.' ||
        strchr(iface, '/') != NULL || strstr(iface, "..") != NULL)
        return -1;
    for (const char *p = iface; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (ch < 0x20U || isspace(ch))
            return -1;
    }
    const char *hnc_dir = getenv("HNC_DIR");
    if (!hnc_dir || hnc_dir[0] != '/' || strstr(hnc_dir, "..") != NULL)
        hnc_dir = "/data/local/hnc";

    char run_dir[512];
    int rn = snprintf(run_dir, sizeof(run_dir), "%s/run", hnc_dir);
    if (rn <= 0 || (size_t)rn >= sizeof(run_dir))
        return -1;
    if (mkdir(run_dir, 0700) && errno != EEXIST)
        return -1;

    int n = snprintf(out, cap, "%s/clsact_egress.%s", run_dir, iface);
    if (n <= 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

static int write_egress_state(const char *iface, unsigned ifindex, int expected, int degraded, int err_code)
{
    char path[576];
    char tmp[600];
    if (egress_state_path(iface, path, sizeof(path)) < 0)
        return -EIO;
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp))
        return -ENAMETOOLONG;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return -errno;
    int ok = dprintf(fd, "expected=%d\ndegraded=%d\nerr=%d\nifindex=%u\n",
                     expected, degraded, err_code, ifindex) > 0;
    if (close(fd) == 0 && ok && rename(tmp, path) == 0)
        return 0;
    unlink(tmp);
    return -EIO;
}

static int remove_egress_state(const char *iface)
{
    char path[576];
    return egress_state_path(iface, path, sizeof(path)) == 0 &&
           (unlink(path) == 0 || errno == ENOENT) ? 0 : -EIO;
}

static int cmd_install(const char *iface, const char *obj, unsigned expected_index)
{
    unsigned ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        LOGE("iface %s not found", iface);
        return RC_IFACE;
    }
    if ((expected_index && ifindex != expected_index) || verify_ether_iface(iface) != 0)
        return RC_IFACE;

    struct elf_ctx c;
    if (elf_load(&c, obj) < 0)
        return RC_BPF;

    uint32_t ip_type = BPF_MAP_TYPE_HASH;
    int raw_ip_fd = create_named_map(&c, "ip_mark_map", BPF_MAP_TYPE_HASH, 4U, 4U, 0, &ip_type);
    if (raw_ip_fd < 0) { elf_free(&c); return RC_BPF; }
    int ip_existed = 0;
    int ip_map_fd = get_or_pin_map(raw_ip_fd, MAP_PIN,
                                   ip_type, 4U, 4U, &ip_existed);
    if (ip_map_fd < 0) { elf_free(&c); return RC_BPF; }

    uint32_t mac_type = BPF_MAP_TYPE_HASH;
    int raw_mac_fd = create_named_map(&c, "mac_mark_map", BPF_MAP_TYPE_HASH,
                                      (uint32_t)sizeof(struct mac_key), 4U, 1, &mac_type);
    int mac_existed = 0;
    int mac_map_fd = -1;
    if (raw_mac_fd == -1) {
        /* Map symbol existed in ELF but BPF_MAP_CREATE failed */
        if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
        close(ip_map_fd);
        elf_free(&c);
        return RC_BPF;
    }
    if (raw_mac_fd >= 0) {
        mac_map_fd = get_or_pin_map(raw_mac_fd, MAC_MAP_PIN,
                                    mac_type, (uint32_t)sizeof(struct mac_key), 4U,
                                    &mac_existed);
        if (mac_map_fd < 0) {
            if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
            close(ip_map_fd);
            elf_free(&c);
            return RC_BPF;
        }
    }

    uint32_t stats_type = BPF_MAP_TYPE_PERCPU_ARRAY;
    int raw_stats_fd = create_named_map(&c, "dev_stats_map", BPF_MAP_TYPE_PERCPU_ARRAY,
                                        4U, 24U, 1, &stats_type);
    int stats_existed = 0;
    int stats_map_fd = -1;
    if (raw_stats_fd == -1) {
        if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
        if (mac_map_fd >= 0 && !mac_existed) (void)unpin_map(MAC_MAP_PIN, mac_map_fd);
        close(ip_map_fd);
        if (mac_map_fd >= 0) close(mac_map_fd);
        elf_free(&c);
        return RC_BPF;
    }
    if (raw_stats_fd >= 0) {
        stats_map_fd = get_or_pin_map(raw_stats_fd, STATS_MAP_PIN,
                                      stats_type, 4U, 24U, &stats_existed);
        if (stats_map_fd < 0) {
            if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
            if (mac_map_fd >= 0 && !mac_existed) (void)unpin_map(MAC_MAP_PIN, mac_map_fd);
            close(ip_map_fd);
            if (mac_map_fd >= 0) close(mac_map_fd);
            elf_free(&c);
            return RC_BPF;
        }
    }

    int has_eg_sec = (mac_map_fd >= 0 && sec_index(&c, "tc_egress") >= 0) ? 1 : 0;
    int prog_in = load_prog_sec(&c, "tc", ip_map_fd, mac_map_fd, stats_map_fd, 0);
    int prog_eg = has_eg_sec ? load_prog_sec(&c, "tc_egress", ip_map_fd, mac_map_fd, stats_map_fd, 1) : -1;
    int eg_load_err = (has_eg_sec && prog_eg < 0) ? errno : 0;
    elf_free(&c);

    if (prog_in < 0) {
        if (prog_eg >= 0) close(prog_eg);
        if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
        if (mac_map_fd >= 0 && !mac_existed) (void)unpin_map(MAC_MAP_PIN, mac_map_fd);
        if (stats_map_fd >= 0 && !stats_existed) (void)unpin_map(STATS_MAP_PIN, stats_map_fd);
        close(ip_map_fd);
        if (mac_map_fd >= 0) close(mac_map_fd);
        if (stats_map_fd >= 0) close(stats_map_fd);
        return RC_BPF;
    }

    int nlfd = rtnl_open();
    if (nlfd < 0) {
        close(prog_in);
        if (prog_eg >= 0) close(prog_eg);
        if (!ip_existed) (void)unpin_map(MAP_PIN, ip_map_fd);
        if (mac_map_fd >= 0 && !mac_existed) (void)unpin_map(MAC_MAP_PIN, mac_map_fd);
        if (stats_map_fd >= 0 && !stats_existed) (void)unpin_map(STATS_MAP_PIN, stats_map_fd);
        close(ip_map_fd);
        if (mac_map_fd >= 0) close(mac_map_fd);
        if (stats_map_fd >= 0) close(stats_map_fd);
        return RC_NETLINK;
    }
    int rc = if_nametoindex(iface) == ifindex ? clsact_qdisc_ensure(nlfd, ifindex) : -ENODEV;
    int partial = 0;
    if (rc == 0)
        rc = bpf_filter_attach_dir(nlfd, ifindex, TC_H_INGRESS_PARENT, prog_in, HNC_PROG_NAME);
    if (rc == 0) {
        int eg_rc = prog_eg >= 0 ? bpf_filter_attach_dir(nlfd, ifindex, TC_H_EGRESS_PARENT,
                                                          prog_eg, HNC_EGRESS_NAME)
                                 : -(eg_load_err ? eg_load_err : EOPNOTSUPP);
        if (eg_rc != 0) {
            partial = 1;
            LOGI("tc_egress degraded on %s (%s); only ingress verified", iface, strerror(-eg_rc));
        }
        rc = write_egress_state(iface, ifindex, !partial, partial, -eg_rc);
        if (if_nametoindex(iface) != ifindex)
            rc = -ENODEV;
    }
    close(nlfd);
    close(prog_in);
    if (prog_eg >= 0) close(prog_eg);
    close(ip_map_fd);
    if (mac_map_fd >= 0) close(mac_map_fd);
    if (stats_map_fd >= 0) close(stats_map_fd);
    return rc != 0 ? RC_NETLINK : partial ? RC_PARTIAL : RC_OK;
}

/* A replacement pin can have the right schema while the attached classifier
 * still reads its old map. Compare live kernel IDs, never a saved marker.
 * 1 = all requested IDs present, 0 = confirmed mismatch, -1 = not observable. */
static int verify_program_maps(uint32_t prog_id, uint32_t ip, uint32_t mac, uint32_t stats)
{
    if (!prog_id || !mac || !stats)
        return -1;
    union bpf_attr_pad a = {0};
    a.attr.prog_id = prog_id;
    int fd = sys_bpf(BPF_PROG_GET_FD_BY_ID, &a);
    if (fd < 0)
        return -1;
    uint32_t ids[8] = {0};
    struct bpf_prog_info info = {0};
    info.nr_map_ids = sizeof(ids) / sizeof(ids[0]);
    info.map_ids = (uint64_t)(uintptr_t)ids;
    memset(&a, 0, sizeof(a));
    a.attr.info.bpf_fd = (uint32_t)fd;
    a.attr.info.info_len = sizeof(info);
    a.attr.info.info = (uint64_t)(uintptr_t)&info;
    int rc = sys_bpf(HNC_BPF_OBJ_GET_INFO_BY_FD, &a);
    close(fd);
    if (rc || info.type != BPF_PROG_TYPE_SCHED_CLS || info.id != prog_id ||
        !info.nr_map_ids || info.nr_map_ids > sizeof(ids) / sizeof(ids[0]))
        return -1;
    int has_ip = !ip, has_mac = 0, has_stats = 0;
    for (uint32_t i = 0; i < info.nr_map_ids; i++) {
        if (!ids[i])
            return -1;
        has_ip |= ids[i] == ip;
        has_mac |= ids[i] == mac;
        has_stats |= ids[i] == stats;
    }
    return has_ip && has_mac && has_stats;
}

/* Read-only bounded check for tier selection. Do not scan all flow tables. */
static int cmd_check_quota(const char *iface)
{
    unsigned idx = if_nametoindex(iface);
    int present = 0, readable = 0, entries = 0, nonzero = 0;
    if (idx)
        probe_tether_limit_state(&present, &readable, &entries, &nonzero, 1);
    if (!idx || if_nametoindex(iface) != idx)
        return RC_IFACE;
    if (!readable)
        return RC_MAP;
    char safe[IFNAMSIZ * 2];
    json_escape_str(iface, safe, sizeof(safe));
    printf("{\"probe\":\"tether_quota\",\"iface\":\"%s\",\"ifindex\":%u,"
           "\"check_available\":true,\"tether_limit_entries\":%d,"
           "\"tether_limit_nonzero\":%d,\"tether_limit_zeroed\":%s}\n",
           safe, idx, entries, nonzero, entries && !nonzero ? "true" : "false");
    return RC_OK;
}

static int cmd_check(const char *iface, int hooks_only)
{
    static const char *const kAppPolicyPaths[] = {
        "/sys/fs/bpf/hnc_app_policy",
        PIN_DIR "/hnc_app_policy",
        PIN_DIR "/app_policy_map",
    };
    static const char *const kDown6Paths[] = {
        "/sys/fs/bpf/tether_downstream6_map",
        "/sys/fs/bpf/tethering/map_offload_tether_downstream6_map",
        "/sys/fs/bpf/map_offload_tether_downstream6_map",
    };
    static const char *const kDown4Paths[] = {
        "/sys/fs/bpf/tether_downstream4_map",
        "/sys/fs/bpf/tethering/map_offload_tether_downstream4_map",
    };
    static const char *const kUp6Paths[] = {
        "/sys/fs/bpf/tether_upstream6_map",
        "/sys/fs/bpf/tethering/map_offload_tether_upstream6_map",
    };
    static const char *const kUp4Paths[] = {
        "/sys/fs/bpf/tether_upstream4_map",
        "/sys/fs/bpf/tethering/map_offload_tether_upstream4_map",
    };

    unsigned ifindex = if_nametoindex(iface);
    int nlfd = rtnl_open();
    uint32_t in_id = 0, eg_id = 0, ip_id = 0, mac_id = 0, stats_id = 0;
    int qd = 0, fl = 0, eg = 0;
    if (nlfd >= 0 && ifindex != 0) {
        qd = clsact_qdisc_exists(nlfd, ifindex);
        if (qd == 1) {
            fl = tc_object_exists(nlfd, ifindex, TC_H_INGRESS_PARENT, RTM_GETTFILTER, &in_id);
            eg = tc_object_exists(nlfd, ifindex, TC_H_EGRESS_PARENT, RTM_GETTFILTER, &eg_id);
        }
    }
    if (nlfd >= 0)
        close(nlfd);

    int mp = 0, mmp = 0, sp = 0, app_present = 0;
    int ip_cnt  = count_pinned_map_by_id(MAP_PIN, &mp, &ip_id);
    int mac_cnt = count_pinned_map_by_id(MAC_MAP_PIN, &mmp, &mac_id);
    {
        int sfd = open_pinned_path(STATS_MAP_PIN, 1);
        if (sfd >= 0) {
            struct bpf_map_info info;
            sp = bpf_map_get_info_by_fd(sfd, &info) == 0 ? 1 : -1;
            if (sp == 1)
                stats_id = info.id;
            close(sfd);
        } else if (errno != ENOENT) {
            sp = -1;
        }
    }
    int app_cnt = hooks_only ? -1 : count_first_readable_map(kAppPolicyPaths,
                                           sizeof(kAppPolicyPaths) / sizeof(kAppPolicyPaths[0]),
                                           &app_present);
    int tether_present = 0, tether_lim_readable = 0;
    int tether_lim_entries = 0, tether_lim_nonzero = 0;
    int down6_cnt = -1, down4_cnt = -1, up6_cnt = -1, up4_cnt = -1;
    if (!hooks_only) {
        probe_tether_limit_state(&tether_present, &tether_lim_readable,
                                 &tether_lim_entries, &tether_lim_nonzero, 0);

        down6_cnt = count_first_readable_map(kDown6Paths, sizeof(kDown6Paths) / sizeof(kDown6Paths[0]),
                                                 &tether_present);
        down4_cnt = count_first_readable_map(kDown4Paths, sizeof(kDown4Paths) / sizeof(kDown4Paths[0]),
                                                 &tether_present);
        up6_cnt   = count_first_readable_map(kUp6Paths, sizeof(kUp6Paths) / sizeof(kUp6Paths[0]),
                                                 &tether_present);
        up4_cnt   = count_first_readable_map(kUp4Paths, sizeof(kUp4Paths) / sizeof(kUp4Paths[0]),
                                                 &tether_present);
    }
    int flow_total = 0;
    if (down6_cnt > 0) flow_total += down6_cnt;
    if (down4_cnt > 0) flow_total += down4_cnt;
    if (up6_cnt > 0)   flow_total += up6_cnt;
    if (up4_cnt > 0)   flow_total += up4_cnt;
    int flow_visible = down6_cnt >= 0 || down4_cnt >= 0 || up6_cnt >= 0 || up4_cnt >= 0;

    int bpf_readable = ip_cnt >= 0 && mac_cnt >= 0;
    int rtnl_ok = nlfd >= 0 && qd >= 0 && fl >= 0 && eg >= 0;
    int maps_ok = mp >= 0 && mmp >= 0 && sp >= 0 &&
                  (mp != 1 || ip_cnt >= 0) && (mmp != 1 || mac_cnt >= 0);
    int complete = qd == 1 && fl == 1 && eg == 1 && sp == 1 && bpf_readable;
    int in_binding = 0, eg_binding = 0;
    if (complete) {
        in_binding = verify_program_maps(in_id, ip_id, mac_id, stats_id);
        eg_binding = verify_program_maps(eg_id, 0, mac_id, stats_id);
    }
    int binding_readable = in_binding >= 0 && eg_binding >= 0;
    int bound = in_binding == 1 && eg_binding == 1;
    int iface_ok = ifindex != 0 && if_nametoindex(iface) == ifindex;
    int available = iface_ok && rtnl_ok && maps_ok && binding_readable;
    int eg_expected = fl == 1 || eg == 1;
    int eg_degraded = eg_expected && (eg != 1 || sp != 1 || mmp != 1 || (complete && eg_binding != 1));
    int is_ok = available && complete && bound;
    const char *reason = !iface_ok ? "iface_unavailable" : !rtnl_ok ? "netlink_unavailable" :
                         !maps_ok ? "map_unreadable" : !binding_readable ? "binding_unavailable" :
                         !qd || !fl ? "not_attached" : !mp ? "map_missing" :
                         complete && !bound ? "binding_mismatch" : eg_degraded ? "egress_degraded" : "ok";

    char safe_iface[IFNAMSIZ * 2];
    json_escape_str(iface, safe_iface, sizeof(safe_iface));
    printf("{\"iface\":\"%s\",\"ifindex\":%u,\"ok\":%s,\"check_available\":%s,\"reason_code\":\"%s\","
           "\"qdisc\":%s,\"bpf_filter\":%s,\"map\":%s,\"mac_map\":%s,\"stats_map\":%s,"
           "\"egress_filter\":%s,\"egress_expected\":%s,\"egress_degraded\":%s,"
           "\"downlink_stats_ok\":%s,\"bpf_map_readable\":%s",
           safe_iface, ifindex, is_ok ? "true" : "false", available ? "true" : "false", reason,
           qd == 1 ? "true" : "false", fl == 1 ? "true" : "false", mp == 1 ? "true" : "false",
           mmp == 1 ? "true" : "false", sp == 1 ? "true" : "false", eg == 1 ? "true" : "false",
           eg_expected ? "true" : "false", eg_degraded ? "true" : "false",
           is_ok ? "true" : "false", bpf_readable ? "true" : "false");
    printf(",\"map_binding_verified\":%s", is_ok ? "true" : "false");
    if (ip_cnt >= 0)
        printf(",\"ip_entries\":%d", ip_cnt);
    if (mac_cnt >= 0)
        printf(",\"mac_entries\":%d", mac_cnt);
    printf(",\"app_policy_map\":%s,\"tether_bpf_present\":%s",
           app_present ? "true" : "false", tether_present ? "true" : "false");
    if (app_cnt >= 0)
        printf(",\"app_policy_entries\":%d", app_cnt);
    if (tether_lim_readable) {
        printf(",\"tether_limit_zeroed\":%s,\"tether_limit_entries\":%d,\"tether_limit_nonzero\":%d",
               (tether_lim_entries > 0 && tether_lim_nonzero == 0) ? "true" : "false",
               tether_lim_entries, tether_lim_nonzero);
    }
    /* 映射中有条目只能证明建立过连接，活动流量由 check_offload.sh 的两次样本判定。 */
    if (down6_cnt >= 0)
        printf(",\"tether_downstream6_entries\":%d", down6_cnt);
    if (flow_visible)
        printf(",\"tether_flow_entries\":%d", flow_total);
    printf(",\"tether_flow_visible\":%s,\"tether_offload_active\":null}\n", flow_visible ? "true" : "false");
    return !iface_ok ? RC_IFACE : !rtnl_ok ? RC_NETLINK : !maps_ok || !binding_readable ? RC_MAP : RC_OK;
}

static int cmd_update(const char *target, const char *markstr)
{
    uint32_t mark = 0, ip_key = 0;
    struct mac_key mk;
    if (parse_and_normalize_mark(markstr, 1, &mark) < 0)
        return RC_MAP;
    int mac = parse_mac_key(target, &mk) == 0;
    if (!mac && inet_pton(AF_INET, target, &ip_key) != 1)
        return RC_MAP;
    const void *key = mac ? (const void *)&mk : (const void *)&ip_key;
    int fd = open_pinned_path(mac ? MAC_MAP_PIN : MAP_PIN, 0);
    if (fd < 0)
        return RC_MAP;
    int rc = mark == 0 ? bpf_map_delete_any(fd, key) : bpf_map_elem_update(fd, key, mark);
    uint32_t actual = 0;
    int readback = bpf_map_lookup_any(fd, key, &actual);
    close(fd);
    if (mark == 0)
        return (rc == 0 || rc == -ENOENT) && readback == -ENOENT ? RC_OK : RC_MAP;
    return rc == 0 && readback == 0 && actual == mark ? RC_OK : RC_MAP;
}

#define MARK_CAPACITY 256U
struct mark_entry {
    uint8_t key[sizeof(struct mac_key)];
    uint32_t value;
};

struct mark_table {
    size_t size;
    struct mark_entry entries[MARK_CAPACITY];
};

struct mark_sync {
    int fd;
    size_t ksz;
    struct mark_table before, desired;
};

static const struct mark_entry *mark_find(const struct mark_table *t, const void *key, size_t ksz)
{
    for (size_t i = 0; i < t->size; i++)
        if (memcmp(t->entries[i].key, key, ksz) == 0)
            return &t->entries[i];
    return NULL;
}

static int mark_put(struct mark_table *t, const void *key, size_t ksz, uint32_t value)
{
    const struct mark_entry *e = mark_find(t, key, ksz);
    if (e)
        return e->value == value ? 0 : -EEXIST;
    if (t->size >= MARK_CAPACITY)
        return -E2BIG;
    memcpy(t->entries[t->size].key, key, ksz);
    t->entries[t->size++].value = value;
    return 0;
}

static int read_marks(struct mark_sync *ip, struct mark_sync *mac)
{
    char line[256];
    int has_v6 = 0;
    while (fgets(line, sizeof(line), stdin)) {
        char key[64], value[64], tail;
        if (!strchr(line, '\n') && !feof(stdin))
            return -EMSGSIZE;
        int n = sscanf(line, "%63s %63s %c", key, value, &tail);
        if (n <= 0 || key[0] == '#')
            continue;
        uint32_t mark;
        if (n != 2 || parse_and_normalize_mark(value, 0, &mark) < 0)
            return -EINVAL;
        struct mac_key mk;
        struct in_addr addr;
        struct in6_addr v6;
        int rc;
        if (parse_mac_key(key, &mk) == 0)
            rc = mark_put(&mac->desired, &mk, mac->ksz, mark);
        else if (inet_pton(AF_INET, key, &addr) == 1)
            rc = mark_put(&ip->desired, &addr.s_addr, ip->ksz, mark);
        else if (inet_pton(AF_INET6, key, &v6) == 1) {
            /* v6 由同批 MAC 项匹配，本版本没有独立 IPv6 地址表。 */
            has_v6 = 1;
            continue;
        } else {
            return -EINVAL;
        }
        if (rc != 0)
            return rc;
    }
    return ferror(stdin) || (has_v6 && !mac->desired.size) ? -EINVAL : 0;
}

static int mark_snapshot(const struct mark_sync *s, struct mark_table *out)
{
    out->size = 0;
    if (s->fd < 0)
        return 0;
    for (;;) {
        uint8_t key[sizeof(struct mac_key)] = {0};
        const void *prev = out->size ? out->entries[out->size - 1].key : NULL;
        int rc = bpf_map_get_next_any(s->fd, prev, key);
        if (rc == -ENOENT)
            return 0;
        uint32_t value = 0;
        if (rc != 0 || out->size >= MARK_CAPACITY || mark_find(out, key, s->ksz) ||
            bpf_map_lookup_any(s->fd, key, &value) != 0)
            return -EIO;
        memcpy(out->entries[out->size].key, key, s->ksz);
        out->entries[out->size++].value = value;
    }
}

static int mark_delta(const struct mark_sync *s, const struct mark_table *old, const struct mark_table *goal)
{
    /* 先回收失效键，满表也能切换设备，不重写未改变的标记。 */
    for (size_t i = 0; i < old->size; i++) {
        const struct mark_entry *e = &old->entries[i];
        if (!mark_find(goal, e->key, s->ksz) && bpf_map_delete_any(s->fd, e->key) != 0)
            return -EIO;
    }
    for (size_t i = 0; i < goal->size; i++) {
        const struct mark_entry *e = &goal->entries[i];
        const struct mark_entry *was = mark_find(old, e->key, s->ksz);
        if ((!was || was->value != e->value) && bpf_map_elem_update(s->fd, e->key, e->value) != 0)
            return -EIO;
    }
    return 0;
}

static int marks_match(const struct mark_sync *s, const struct mark_table *want)
{
    struct mark_table actual;
    if (mark_snapshot(s, &actual) != 0 || actual.size != want->size)
        return 0;
    for (size_t i = 0; i < actual.size; i++) {
        const struct mark_entry *got = &actual.entries[i];
        const struct mark_entry *e = mark_find(want, got->key, s->ksz);
        if (!e || e->value != got->value)
            return 0;
    }
    return 1;
}

static int restore_marks(const struct mark_sync *s)
{
    struct mark_table partial;
    return mark_snapshot(s, &partial) == 0 && mark_delta(s, &partial, &s->before) == 0 &&
           marks_match(s, &s->before);
}

static int cmd_sync(void)
{
    struct mark_sync ip = { .fd = -1, .ksz = sizeof(uint32_t) };
    struct mark_sync mac = { .fd = -1, .ksz = sizeof(struct mac_key) };
    int rc = read_marks(&ip, &mac);
    if (rc != 0) {
        LOGE("sync: invalid or incomplete request (%s)", strerror(-rc));
        return RC_MAP;
    }
    ip.fd = open_pinned_path(MAP_PIN, 0);
    if (ip.fd < 0)
        return RC_MAP;
    mac.fd = open_pinned_path(MAC_MAP_PIN, 1);
    if ((mac.fd < 0 && (errno != ENOENT || mac.desired.size)) ||
        mark_snapshot(&ip, &ip.before) || mark_snapshot(&mac, &mac.before)) {
        LOGE("sync: cannot read current mark tables");
        rc = RC_MAP;
    } else if (mark_delta(&ip, &ip.before, &ip.desired) ||
               mark_delta(&mac, &mac.before, &mac.desired) ||
               !marks_match(&ip, &ip.desired) || !marks_match(&mac, &mac.desired)) {
        int ip_ok = restore_marks(&ip);
        int mac_ok = restore_marks(&mac);
        LOGE("sync failed; rollback verified: ip=%d mac=%d", ip_ok, mac_ok);
        rc = RC_MAP;
    }
    close(ip.fd);
    if (mac.fd >= 0)
        close(mac.fd);
    if (!rc)
        LOGI("sync: verified ip=%zu mac=%zu", ip.desired.size, mac.desired.size);
    return rc;
}

static int detach_hnc_filters_on_ifindex(int nlfd, unsigned ifindex)
{
    int qd = clsact_qdisc_exists(nlfd, ifindex);
    if (qd != 1)
        return qd;
    int in = bpf_filter_detach_dir(nlfd, ifindex, TC_H_INGRESS_PARENT);
    int eg = bpf_filter_detach_dir(nlfd, ifindex, TC_H_EGRESS_PARENT);
    return in < 0 ? in : eg;
}

/* 不论普通清理还是 --all，只有确认每个接口都不再引用 HNC 后才可以移除共享 pin。 */
static int scan_hnc_filters(int nlfd, int detach)
{
    DIR *dir = opendir("/sys/class/net");
    if (!dir)
        return -1;
    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent *de = readdir(dir);
        if (!de) {
            if (errno != 0)
                rc = -1;
            break;
        }
        const char *name = de->d_name;
        if (name[0] == '.' || strcmp(name, "lo") == 0)
            continue;
        unsigned idx = if_nametoindex(name);
        if (idx == 0U) {
            if (errno != ENXIO && errno != ENODEV)
                rc = -1;
            continue;
        }
        if (detach) {
            if (detach_hnc_filters_on_ifindex(nlfd, idx) != 0 ||
                remove_egress_state(name) != 0)
                rc = -1;
            continue;
        }
        int qd = clsact_qdisc_exists(nlfd, idx);
        if (qd == 0)
            continue;
        if (qd < 0) {
            rc = -1;
            break;
        }
        int in = bpf_filter_exists_dir(nlfd, idx, TC_H_INGRESS_PARENT);
        int eg = bpf_filter_exists_dir(nlfd, idx, TC_H_EGRESS_PARENT);
        if (in < 0 || eg < 0) {
            rc = -1;
            break;
        }
        if (in || eg) {
            if (!rc)
                rc = 1;
            break;
        }
    }
    closedir(dir);
    return rc;
}

static int cmd_uninstall(const char *iface, int force_all, unsigned expected_index)
{
    if (!iface || !iface[0])
        return RC_USAGE;
    int all = strcmp(iface, "--all") == 0;
    int nlfd = rtnl_open();
    if (nlfd < 0)
        return RC_NETLINK;
    int rc = 0;
    if (all) {
        rc = scan_hnc_filters(nlfd, 1);
    } else {
        unsigned ifindex = if_nametoindex(iface);
        /* 同名新代不是旧记录的卸载目标。仅检查共享 pin 是否还在使用。 */
        int replaced = expected_index && ifindex && ifindex != expected_index;
        if (ifindex && !replaced)
            rc = detach_hnc_filters_on_ifindex(nlfd, ifindex);
        else if (!ifindex && errno != ENXIO && errno != ENODEV)
            rc = -1;
        if (rc == 0 && !replaced)
            rc = remove_egress_state(iface);
    }
    int others = rc == 0 ? scan_hnc_filters(nlfd, 0) : -1;
    close(nlfd);
    if (others < 0 || (others > 0 && (force_all || all))) {
        LOGE("cannot verify cleanup of %s, retaining shared pins", iface);
        return RC_NETLINK;
    }
    if (others > 0)
        return RC_OK;
    int ip = unpin_map(MAP_PIN, -1);
    int mac = unpin_map(MAC_MAP_PIN, -1);
    int stats = unpin_map(STATS_MAP_PIN, -1);
    return ip || mac || stats ? RC_MAP : RC_OK;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "usage:\n"
        "  %s install   <iface> [obj_path] [--ifindex N]\n"
        "  %s repair    <iface> [obj_path] [--ifindex N]\n"
        "  %s check     <iface> [--hooks|--quota]\n"
        "  %s update    <ip|mac> <mark>\n"
        "  %s sync                     (reads '<ip|mac> <mark>' lines from stdin)\n"
        "  %s uninstall <iface|--all> [--all|--ifindex N]\n"
        "  %s --version\n",
        prog, prog, prog, prog, prog, prog, prog);
}

static int run_command(int argc, char **argv)
{
    if (argc < 2) { usage(argv[0]); return RC_USAGE; }
    const char *cmd = argv[1];
    unsigned expected_index = 0;
    if (argc >= 5 && !strcmp(argv[argc-2], "--ifindex") &&
        (!strcmp(cmd, "install") || !strcmp(cmd, "repair") || !strcmp(cmd, "uninstall"))) {
        char *end = NULL;
        errno = 0;
        unsigned long n = strtoul(argv[argc-1], &end, 10);
        if (errno || !n || n > INT32_MAX || *end || !isdigit((unsigned char)argv[argc-1][0]) ||
            !strcmp(argv[2], "--all"))
            return RC_USAGE;
        expected_index = (unsigned)n;
        argc -= 2;
    }
    if (strcmp(cmd, "--version") == 0) {
        printf("hnc_clsact_ctl %s\n", HNC_VERSION);
        return RC_OK;
    }
    if (strcmp(cmd, "install") == 0 || strcmp(cmd, "repair") == 0) {
        if (argc < 3) { usage(argv[0]); return RC_USAGE; }
        const char *obj = NULL;
        if (argc >= 4) {
            obj = argv[3];
        } else {
            const char *env_obj = getenv("HNC_CLSACT_OBJ");
            if (env_obj && env_obj[0] == '/' && strstr(env_obj, "..") == NULL)
                obj = env_obj;
            else
                obj = OBJ_PATH_DEFAULT;
        }
        if (argc > 4 || !strcmp(obj, "--ifindex"))
            return RC_USAGE;
        return cmd_install(argv[2], obj, expected_index);
    }
    if (strcmp(cmd, "check") == 0) {
        if (argc == 4 && !strcmp(argv[3], "--quota"))
            return cmd_check_quota(argv[2]);
        if (argc < 3 || argc > 4 || (argc == 4 && strcmp(argv[3], "--hooks")))
            return RC_USAGE;
        return cmd_check(argv[2], argc == 4);
    }
    if (strcmp(cmd, "update") == 0) {
        if (argc < 4) { usage(argv[0]); return RC_USAGE; }
        return cmd_update(argv[2], argv[3]);
    }
    if (strcmp(cmd, "sync") == 0)
        return cmd_sync();
    if (strcmp(cmd, "uninstall") == 0) {
        if (argc < 3) { usage(argv[0]); return RC_USAGE; }
        int force_all = (argc >= 4 && strcmp(argv[3], "--all") == 0) ? 1 : 0;
        if (argc != 3 && !(argc == 4 && force_all && !expected_index))
            return RC_USAGE;
        return cmd_uninstall(argv[2], force_all, expected_index);
    }
    usage(argv[0]);
    return RC_USAGE;
}

/* guard、tc 恢复与独立同步可能同时触发，共享 pin 的写入由同一把进程锁串行化。 */
static int writer_lock(void)
{
    const char *dir = getenv("HNC_DIR");
    if (!dir || dir[0] != '/' || strstr(dir, ".."))
        dir = "/data/local/hnc";
    char path[576];
    int n = snprintf(path, sizeof(path), "%s/run", dir);
    if (n <= 0 || (size_t)n >= sizeof(path) || (mkdir(path, 0700) != 0 && errno != EEXIST))
        return -1;
    n = snprintf(path, sizeof(path), "%s/run/clsact_ctl.lock", dir);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1) {
        for (int i = 0; i < 40; i++) {
            if (flock(fd, LOCK_EX | LOCK_NB) == 0)
                return fd;
            if (errno != EWOULDBLOCK && errno != EINTR)
                break;
            usleep(50000);
        }
    }
    close(fd);
    return -1;
}

int main(int argc, char **argv)
{
    if (argc < 2 || (strcmp(argv[1], "install") && strcmp(argv[1], "repair") &&
                     strcmp(argv[1], "update") && strcmp(argv[1], "sync") &&
                     strcmp(argv[1], "uninstall")))
        return run_command(argc, argv);
    int fd = writer_lock();
    if (fd < 0) {
        LOGE("cannot acquire clsact writer lock");
        return RC_MAP;
    }
    int rc = run_command(argc, argv);
    close(fd);
    return rc;
}
