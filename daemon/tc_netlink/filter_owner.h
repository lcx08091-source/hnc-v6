/* SPDX-License-Identifier: GPL-2.0 */
/* 入口过滤器可能与系统及其他模块共用同一优先级。只认本工具写入的 cookie、
 * 对应动作及具体 handle。无法确认来源时拒绝覆盖，禁止按优先级整段删除。
 * 只在 hnc_tc_ingress.c 引入，复用其定长 netlink 请求和序列号。 */
#ifndef HNC_TC_FILTER_OWNER_H
#define HNC_TC_FILTER_OWNER_H

#define HNC_ACT_COOKIE 6U /* TCA_ACT_COOKIE，兼容早期 NDK 头文件 */
#define HNC_TCA_CHAIN 11U
#define HNC_FILTER_REPLY_MAX (64U * 1024U)
#define HNC_FILTER_MAX_PARTS 128
static const char redirect_cookie[] = "hnc.redirect.1";
static const char police_cookie[] = "hnc.police.1";

struct hnc_filter {
    uint32_t handle;
    uint32_t target;
    uint64_t rate;
    uint8_t src[16];
    uint8_t src_len;
};

static const struct rtattr *tc_attr(const void *start, size_t len, unsigned type)
{
    const uint8_t *p = start;
    while (len >= sizeof(struct rtattr)) {
        if ((uintptr_t)p % _Alignof(struct rtattr))
            return NULL;
        const struct rtattr *a = (const void *)p;
        if (a->rta_len < sizeof(*a) || a->rta_len > len)
            return NULL;
        if ((a->rta_type & 0x3fffU) == type)
            return a;
        size_t step = RTA_ALIGN(a->rta_len);
        if (step > len)
            break;
        len -= step;
        p += step;
    }
    return NULL;
}

static const struct rtattr *tc_nested(const struct rtattr *parent, unsigned type)
{
    return parent ? tc_attr(RTA_DATA(parent), RTA_PAYLOAD(parent), type) : NULL;
}

static int tc_attr_is(const struct rtattr *a, const char *s)
{
    return a && (size_t)RTA_PAYLOAD(a) == strlen(s) + 1 &&
           memcmp(RTA_DATA(a), s, strlen(s) + 1) == 0;
}

static int tc_copy(const struct rtattr *a, void *out, size_t size)
{
    if (!a || (size_t)RTA_PAYLOAD(a) < size)
        return -EBADMSG;
    memcpy(out, RTA_DATA(a), size);
    return 0;
}

static int police_source(const struct rtattr *sel, uint16_t proto, struct hnc_filter *out)
{
    const unsigned n = proto == ETH_P_IP ? 1U : proto == ETH_P_IPV6 ? 4U : 0U;
    struct tc_u32_sel s;
    if (!n || tc_copy(sel, &s, sizeof(s)) < 0 || s.nkeys != n ||
        s.flags != TC_U32_TERMINAL ||
        (size_t)RTA_PAYLOAD(sel) < sizeof(s) + sizeof(struct tc_u32_key)*n)
        return -EEXIST;
    for (unsigned i = 0; i < n; ++i) {
        struct tc_u32_key key;
        memcpy(&key, (const uint8_t *)RTA_DATA(sel) + sizeof(s) + i*sizeof(key), sizeof(key));
        if (key.off != (n == 1 ? 12 : 8 + 4*(int)i) || key.mask != 0xffffffffU || key.offmask)
            return -EEXIST;
        memcpy(out->src + 4*i, &key.val, 4);
    }
    out->src_len = (uint8_t)(n*4);
    return 0;
}

static int read_filter(const struct nlmsghdr *h, int ifindex, int prio,
                       uint16_t proto, int police, struct hnc_filter *out)
{
    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct tcmsg)))
        return -EBADMSG;
    const struct tcmsg *t = NLMSG_DATA(h);
    if (t->tcm_ifindex != ifindex || t->tcm_parent != HNC_TC_H_INGRESS_PARENT ||
        (int)(t->tcm_info >> 16) != prio)
        return 0;
    const uint8_t *attrs = (const uint8_t *)t + NLMSG_ALIGN(sizeof(*t));
    size_t bytes = h->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
    const struct rtattr *chain_attr = tc_attr(attrs, bytes, HNC_TCA_CHAIN);
    uint32_t chain = 0;
    if (chain_attr && tc_copy(chain_attr, &chain, sizeof(chain)) < 0)
        return -EBADMSG;
    if (chain)
        return 0;
    if (ntohs((uint16_t)t->tcm_info) != proto)
        return -EEXIST;
    /* 协议头自身无 handle。u32 哈希表也不是规则，绝不能把它作为删除目标。 */
    if (!t->tcm_handle)
        return 0;
    const struct rtattr *kind = tc_attr(attrs, bytes, TCA_KIND);
    const struct rtattr *opt = tc_attr(attrs, bytes, TCA_OPTIONS);
    const int u32 = tc_attr_is(kind, "u32");
    if (u32 && TC_U32_NODE(t->tcm_handle) == 0)
        return 0;
    if (out->handle || (!tc_attr_is(kind, "matchall") && !(u32 && police)))
        return -EEXIST;
    const struct rtattr *actions = tc_nested(opt, u32 ? TCA_U32_ACT : TCA_MATCHALL_ACT);
    const struct rtattr *act = tc_nested(actions, 1);
    if (!act || tc_nested(actions, 2) ||
        !tc_attr_is(tc_nested(act, HNC_ACT_COOKIE), police ? police_cookie : redirect_cookie) ||
        !tc_attr_is(tc_nested(act, TCA_ACT_KIND), police ? "police" : "mirred"))
        return -EEXIST;
    const struct rtattr *params = tc_nested(act, TCA_ACT_OPTIONS);
    if (police) {
        struct tc_police pol;
        if (tc_copy(tc_nested(params, TCA_POLICE_TBF), &pol, sizeof(pol)) < 0 ||
            pol.action != TC_POLICE_SHOT)
            return -EBADMSG;
        out->rate = pol.rate.rate;
        const struct rtattr *rate64 = tc_nested(params, HNC_TCA_POLICE_RATE64);
        if (rate64 && tc_copy(rate64, &out->rate, sizeof(out->rate)) < 0)
            return -EBADMSG;
        if (u32 && police_source(tc_nested(opt, TCA_U32_SEL), proto, out) < 0)
            return -EEXIST;
    } else {
        struct tc_mirred mir;
        if (tc_copy(tc_nested(params, TCA_MIRRED_PARMS), &mir, sizeof(mir)) < 0 ||
            mir.eaction != TCA_EGRESS_REDIR || mir.action != TC_ACT_STOLEN)
            return -EBADMSG;
        out->target = mir.ifindex;
    }
    out->handle = t->tcm_handle;
    return 0;
}

static int lookup_filter(int fd, int ifindex, int prio, uint16_t proto, int police,
                         struct hnc_filter *out)
{
    union nl_tc_req req = {0};
    struct sockaddr_nl remote = { .nl_family = AF_NETLINK };
    struct nlmsghdr *n = &req.m.n;
    n->nlmsg_len = NLMSG_LENGTH(sizeof(req.m.t));
    n->nlmsg_type = RTM_GETTFILTER;
    n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    n->nlmsg_seq = ++g_seq;
    req.m.t.tcm_ifindex = ifindex;
    req.m.t.tcm_parent = HNC_TC_H_INGRESS_PARENT;
    req.m.t.tcm_info = TC_H_MAKE((uint32_t)prio << 16, 0);
    memset(out, 0, sizeof(*out));
    ssize_t sent = sendto(fd, n, n->nlmsg_len, MSG_NOSIGNAL,
                          (struct sockaddr *)&remote, sizeof(remote));
    if (sent != (ssize_t)n->nlmsg_len)
        return sent < 0 ? -errno : -EIO;
    _Alignas(8) uint8_t raw[HNC_FILTER_REPLY_MAX];
    int verdict = 0;
    /* 即使已发现冲突也读完同一序列的 dump，避免影响双栈操作的下一条消息。 */
    for (int i = 0; i < HNC_FILTER_MAX_PARTS; ++i) {
        struct iovec iov = { .iov_base = raw, .iov_len = sizeof(raw) };
        struct msghdr msg = { .msg_name = &remote, .msg_namelen = sizeof(remote),
                               .msg_iov = &iov, .msg_iovlen = 1 };
        ssize_t len = recvmsg(fd, &msg, 0);
        if (len < 0 && errno == EINTR)
            continue;
        if (len < 0)
            return -errno;
        if (len == 0 || msg.msg_flags & MSG_TRUNC || msg.msg_namelen != (socklen_t)sizeof(remote) ||
            remote.nl_pid != 0 || remote.nl_family != AF_NETLINK)
            return -EBADMSG;
        size_t rem = (size_t)len;
        for (size_t off = 0; rem > 0; ) {
            if (off % _Alignof(struct nlmsghdr))
                return -EBADMSG;
            const struct nlmsghdr *h = (const void *)(raw + off);
            if (rem < sizeof(*h) || h->nlmsg_len < sizeof(*h) || h->nlmsg_len > rem)
                return -EBADMSG;
            size_t step = NLMSG_ALIGN(h->nlmsg_len);
            if (step > rem) step = rem;
            off += step;
            rem -= step;
            if (h->nlmsg_seq != n->nlmsg_seq)
                continue;
            if (h->nlmsg_flags & NLM_F_DUMP_INTR)
                return -EINTR;
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                int status = 0;
                if (h->nlmsg_len >= NLMSG_LENGTH(sizeof(status)))
                    memcpy(&status, NLMSG_DATA(h), sizeof(status));
                else if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_len != NLMSG_LENGTH(0))
                    return -EBADMSG;
                if (status != 0)
                    return status < 0 ? status : -EPROTO;
                return h->nlmsg_type == NLMSG_DONE ? verdict : -EPROTO;
            }
            if (h->nlmsg_type != RTM_NEWTFILTER)
                return -EPROTO;
            if (!verdict)
                verdict = read_filter(h, ifindex, prio, proto, police, out);
        }
    }
    return -E2BIG;
}
#endif
