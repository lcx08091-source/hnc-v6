/* SPDX-License-Identifier: GPL-2.0 */
/* 测试中所有网络调用都在内存中响应，不能发送真实请求。 */
#define _GNU_SOURCE
#include <assert.h>
#include <sys/socket.h>
static ssize_t stub_send(int, const struct msghdr *, int);
static ssize_t stub_recvmsg(int, struct msghdr *, int);
static int stub_sockopt(int, int, int, const void *, socklen_t);
#define main ctl_main
#define sendmsg stub_send
#define recvmsg stub_recvmsg
#define setsockopt stub_sockopt
#include "../../daemon/clsact_ctl/main.c"
#undef setsockopt
#undef recvmsg
#undef sendmsg
#undef main

enum fault {
    NORMAL, DENIED, ACK_ONLY, INTERRUPTED, TRUNCATED, WRONG_PID, BAD_KIND, BAD_ATTR,
    OTHER_PARENT, OTHER_HANDLE, OTHER_PROTO, OTHER_IF, OTHER_PREF, OTHER_CHAIN,
    NO_DIRECT, DROPPED, WRITE_DENIED, DONE_ERROR
};
static struct nl_tc_req last;
static struct {
    enum fault fault;
    const char *name, *qdisc;
    int requests, writes, phase;
    unsigned flags;
} fake;

static int stub_sockopt(int fd, int level, int opt, const void *buf, socklen_t len)
{
    (void)fd; (void)level; (void)opt; (void)buf; (void)len;
    return 0;
}

static ssize_t stub_send(int fd, const struct msghdr *msg, int flags)
{
    (void)fd; (void)flags;
    assert(msg->msg_iovlen == 1);
    size_t len = msg->msg_iov[0].iov_len;
    assert(len <= sizeof(last));
    memset(&last, 0, sizeof(last));
    memcpy(&last, msg->msg_iov[0].iov_base, len);
    fake.requests++;
    fake.phase = 0;
    if (last.n.nlmsg_type == RTM_NEWQDISC || last.n.nlmsg_type == RTM_NEWTFILTER ||
        last.n.nlmsg_type == RTM_DELTFILTER) {
        fake.flags = last.n.nlmsg_flags;
        fake.writes++;
    }
    return (ssize_t)len;
}

static ssize_t emit_reply(void *data, size_t maxlen)
{
    struct nl_tc_req reply;
    memset(&reply, 0, sizeof(reply));
    reply.n.nlmsg_seq = last.n.nlmsg_seq;
    reply.n.nlmsg_len = NLMSG_LENGTH(sizeof(reply.t));
    reply.t = last.t;
    int qdisc = last.n.nlmsg_type == RTM_GETQDISC;
    int query = qdisc || last.n.nlmsg_type == RTM_GETTFILTER;
    const char *name = last.t.tcm_parent == TC_H_EGRESS_PARENT ? HNC_EGRESS_NAME : HNC_PROG_NAME;
    if (fake.phase++ > 1) {
        errno = EAGAIN;
        return -1;
    }
    if (!query || fake.fault == DENIED || fake.fault == ACK_ONLY) {
        int err = 0;
        if (fake.fault == DENIED || (!query && fake.fault == WRITE_DENIED))
            err = -EPERM;
        else if (!query && last.n.nlmsg_type == RTM_NEWQDISC && fake.qdisc)
            err = -EEXIST;
        else if (!query && last.n.nlmsg_type == RTM_NEWTFILTER && fake.name &&
                 (last.n.nlmsg_flags & NLM_F_EXCL))
            err = -EEXIST;
        else if (!query && fake.fault != DROPPED) {
            if (last.n.nlmsg_type == RTM_NEWTFILTER) fake.name = name;
            if (last.n.nlmsg_type == RTM_DELTFILTER) fake.name = NULL;
            if (last.n.nlmsg_type == RTM_NEWQDISC) fake.qdisc = "clsact";
        }
        struct nlmsgerr ack = { .error = err, .msg = last.n };
        reply.n.nlmsg_type = NLMSG_ERROR;
        reply.n.nlmsg_len = NLMSG_LENGTH(sizeof(ack));
        memcpy(NLMSG_DATA(&reply.n), &ack, sizeof(ack));
    } else if (fake.phase == 2 || !(qdisc ? fake.qdisc : fake.name)) {
        int err = fake.fault == DONE_ERROR ? -EINTR : 0;
        reply.n.nlmsg_type = NLMSG_DONE;
        reply.n.nlmsg_len = NLMSG_LENGTH(sizeof(err));
        reply.n.nlmsg_flags = NLM_F_MULTI | (fake.fault == INTERRUPTED ? NLM_F_DUMP_INTR : 0);
        memcpy(NLMSG_DATA(&reply.n), &err, sizeof(err));
    } else {
        reply.n.nlmsg_type = qdisc ? RTM_NEWQDISC : RTM_NEWTFILTER;
        reply.n.nlmsg_flags = NLM_F_MULTI;
        reply.t.tcm_ifindex = fake.fault == OTHER_IF ? 9 : 7;
        reply.t.tcm_parent = qdisc ? TC_H_CLSACT_PARENT : last.t.tcm_parent;
        if (fake.fault == OTHER_PARENT) reply.t.tcm_parent ^= 1;
        reply.t.tcm_handle = qdisc ? TC_H_CLSACT_HANDLE : HNC_FILTER_HANDLE;
        if (fake.fault == OTHER_HANDLE) reply.t.tcm_handle++;
        reply.t.tcm_info = (fake.fault == OTHER_PREF ? 2U : 1U) << 16 |
                           htons(fake.fault == OTHER_PROTO ? ETH_P_IP : ETH_P_ALL);
        const char *kind = qdisc ? fake.qdisc : fake.fault == BAD_KIND ? "u32" : HNC_FILTER_KIND;
        assert(addattr_l(&reply.n, sizeof(reply), TCA_KIND, kind, strlen(kind) + 1) == 0);
        if (!qdisc) {
            size_t off = 0;
            uint32_t direct = fake.fault == NO_DIRECT ? 0 : TCA_BPF_FLAG_ACT_DIRECT;
            uint32_t chain = fake.fault == OTHER_CHAIN ? 2 : 0;
            assert(addattr_l(&reply.n, sizeof(reply), TCA_CHAIN, &chain, sizeof(chain)) == 0);
            assert(addattr_nest(&reply.n, sizeof(reply), TCA_OPTIONS | NLA_F_NESTED, &off) == 0);
            assert(addattr_l(&reply.n, sizeof(reply), TCA_BPF_NAME, fake.name, strlen(fake.name) + 1) == 0);
            assert(addattr_l(&reply.n, sizeof(reply), TCA_BPF_FLAGS, &direct, sizeof(direct)) == 0);
            uint32_t id = 101;
            assert(addattr_l(&reply.n, sizeof(reply), TCA_BPF_ID, &id, sizeof(id)) == 0);
            addattr_nest_end(&reply.n, off);
            if (fake.fault == BAD_ATTR) reply.attr_buf[0] = 0;
        }
    }
    assert(reply.n.nlmsg_len <= maxlen);
    memcpy(data, &reply, reply.n.nlmsg_len);
    return (ssize_t)reply.n.nlmsg_len;
}

static ssize_t stub_recvmsg(int fd, struct msghdr *msg, int flags)
{
    (void)fd; (void)flags;
    assert(msg->msg_iovlen == 1 && msg->msg_namelen == sizeof(struct sockaddr_nl));
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_pid = fake.fault == WRONG_PID ? 7U : 0U };
    memcpy(msg->msg_name, &sa, sizeof(sa));
    if (fake.fault == TRUNCATED) msg->msg_flags = MSG_TRUNC;
    return emit_reply(msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
}

static void reset(const char *name, enum fault fault)
{
    memset(&fake, 0, sizeof(fake));
    fake.name = name;
    fake.fault = fault;
}

static int errors;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL line %d fault=%d: %s\n", __LINE__, fake.fault, #x); errors++; } } while (0)
int main(void)
{
    const uint32_t in = TC_H_INGRESS_PARENT;
    const uint32_t eg = TC_H_EGRESS_PARENT;
    reset(HNC_PROG_NAME, NORMAL);
    uint32_t id = 0;
    CHECK(tc_object_exists(9, 7, in, RTM_GETTFILTER, &id) == 1 && id == 101);
    id = 0;
    CHECK(tc_object_exists(9, 7, eg, RTM_GETTFILTER, &id) == 0 && id == 0);
    CHECK(!fake.writes);
    CHECK(bpf_filter_exists_dir(9, 7, in) == 1);
    CHECK(bpf_filter_exists_dir(9, 7, eg) == 0);
    reset(HNC_EGRESS_NAME, NORMAL);
    CHECK(bpf_filter_exists_dir(9, 7, in) == 0);
    CHECK(bpf_filter_exists_dir(9, 7, eg) == 1);
    reset("hnc_clsact_other", NORMAL);
    CHECK(bpf_filter_exists_dir(9, 7, in) == 0);
    CHECK(bpf_filter_detach_dir(9, 7, in) == 0 && fake.writes == 0);
    CHECK(bpf_filter_attach_dir(9, 7, in, 3, HNC_PROG_NAME) < 0 && !(fake.flags & NLM_F_REPLACE));
    for (int f = DENIED; f <= NO_DIRECT; f++) {
        reset(HNC_PROG_NAME, (enum fault)f);
        int rc = bpf_filter_exists_dir(9, 7, in);
        if (f <= WRONG_PID || f == BAD_ATTR) CHECK(rc < 0);
        else CHECK(rc == 0);
        (void)bpf_filter_detach_dir(9, 7, in);
        CHECK(fake.writes == 0);
    }
    reset(HNC_PROG_NAME, DONE_ERROR);
    CHECK(bpf_filter_exists_dir(9, 7, in) < 0);
    reset(NULL, NORMAL);
    CHECK(clsact_qdisc_exists(9, 7) == 0);
    CHECK(clsact_qdisc_ensure(9, 7) == 0 && fake.writes == 1);
    CHECK(clsact_qdisc_exists(9, 7) == 1);
    fake.qdisc = "ingress";
    CHECK(clsact_qdisc_exists(9, 7) == 0);
    CHECK(clsact_qdisc_ensure(9, 7) < 0);
    reset(NULL, DROPPED);
    CHECK(clsact_qdisc_ensure(9, 7) < 0);
    CHECK(bpf_filter_attach_dir(9, 7, in, 3, HNC_PROG_NAME) < 0);
    reset(HNC_PROG_NAME, DROPPED);
    CHECK(bpf_filter_detach_dir(9, 7, in) < 0);
    reset(NULL, DENIED);
    CHECK(bpf_filter_attach_dir(9, 7, in, 3, HNC_PROG_NAME) < 0 && fake.writes == 0);
    reset(NULL, NORMAL);
    CHECK(bpf_filter_attach_dir(9, 7, in, 3, HNC_PROG_NAME) == 0 && (fake.flags & NLM_F_EXCL));
    CHECK(bpf_filter_attach_dir(9, 7, in, 3, HNC_PROG_NAME) == 0 && (fake.flags & NLM_F_REPLACE));
    fake.fault = WRITE_DENIED;
    CHECK(bpf_filter_detach_dir(9, 7, in) < 0);
    fake.fault = NORMAL;
    CHECK(bpf_filter_detach_dir(9, 7, in) == 0 && !fake.name);
    CHECK(bpf_filter_detach_dir(9, 7, in) == 0 && fake.writes == 4);
    fprintf(stderr, "clsact mock errors=%d\n", errors);
    return errors != 0;
}
