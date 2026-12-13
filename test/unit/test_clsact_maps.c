/* SPDX-License-Identifier: GPL-2.0 */
/* 仅在内存中模拟 BPF。禁止使用实际 map 和网络接口。 */
#define _GNU_SOURCE
#include <assert.h>
#include <stdarg.h>
#include <unistd.h>
#include <sys/stat.h>
static long mock_syscall(long, ...);
static int mock_unlink(const char *);
static int mock_close(int);
#define mkdir(path, mode) (errno=EACCES,-1)
#define syscall mock_syscall
#define unlink mock_unlink
#define close mock_close
#define main ctl_main
#include "../../daemon/clsact_ctl/main.c"
#undef main
#undef mkdir
#undef close
#undef unlink
#undef syscall

enum { IP = 10, MAC, STATS, NEWFD, PROG, QUOTA };
static struct fake_map {
    struct bpf_map_info info;
    int present, count;
    struct { uint8_t key[8]; uint32_t val; } data[256];
} maps[3];

static struct {
    int deny_open, deny_info, deny_lookup, deny_next, fail_write, drop_write;
    int writes, reads, unlinks, bad_ids;
    int quota_count, quota_nonzero, repeat, remount, opens, wrong_size;
} ctl;

static void reset(void)
{
    memset(&ctl, 0, sizeof(ctl));
    memset(maps, 0, sizeof(maps));
    for (unsigned i = 0; i < 3; i++) {
        maps[i].present = 1;
        maps[i].info.id = i + 1;
        maps[i].info.type = i == 2 ? BPF_MAP_TYPE_PERCPU_ARRAY : BPF_MAP_TYPE_HASH;
        maps[i].info.max_entries = i == 2 ? 128 : 256;
        maps[i].info.key_size = i == 1 ? 8 : 4;
        maps[i].info.value_size = i == 2 ? 24 : 4;
    }
}

static int keyindex(struct fake_map *m, const void *key)
{
    assert(m->info.key_size <= 8);
    for (int i = 0; key && i < m->count; i++)
        if (!memcmp(key, m->data[i].key, m->info.key_size)) return i;
    return -1;
}

static int err(int e)
{
    errno = e;
    return -1;
}

static int mock_close(int fd)
{
    assert(fd >= IP && fd <= QUOTA);
    return 0;
}

static int mock_unlink(const char *path)
{
    ctl.unlinks++;
    assert(!strncmp(path, PIN_DIR "/", strlen(PIN_DIR) + 1));
    return 0;
}

static long mock_syscall(long num, ...)
{
    assert(num == SYS_BPF_NO);
    va_list ap;
    va_start(ap, num);
    int cmd = va_arg(ap, int);
    union bpf_attr_pad *pad = va_arg(ap, union bpf_attr_pad *);
    va_end(ap);
    union bpf_attr *a = &pad->attr;
    if (cmd == BPF_PROG_GET_FD_BY_ID) {
        if (a->prog_id != 101 || ctl.deny_open == PROG) return err(EPERM);
        return PROG;
    }
    if (cmd == BPF_OBJ_GET) {
        const char *path = (const char *)(uintptr_t)a->pathname;
        if (!strcmp(path, HNC_TETHER_LIMIT_PIN)) {
            ctl.opens++;
            return ctl.deny_open == QUOTA ? err(EACCES) : QUOTA;
        }
        int fd = !strcmp(path, MAP_PIN) ? IP : !strcmp(path, MAC_MAP_PIN) ? MAC :
                 !strcmp(path, STATS_MAP_PIN) ? STATS : -1;
        if (fd < 0 || !maps[fd-IP].present) return err(ENOENT);
        if (ctl.deny_open == fd) return err(EPERM);
        return fd;
    }
    if (cmd == HNC_BPF_OBJ_GET_INFO_BY_FD) {
        int fd = (int)a->info.bpf_fd;
        assert(fd >= IP && fd <= QUOTA);
        if (ctl.deny_info == fd) return err(EPERM);
        if (fd == QUOTA) {
            struct bpf_map_info *p = (struct bpf_map_info *)(uintptr_t)a->info.info;
            p->type = BPF_MAP_TYPE_HASH;
            p->id = (ctl.remount && ctl.opens > 1) ? 10 : 9;
            p->key_size = 4;
            p->value_size = ctl.wrong_size ? 20 : 8;
            return 0;
        }
        if (fd == PROG) {
            struct bpf_prog_info *p = (struct bpf_prog_info *)(uintptr_t)a->info.info;
            assert(a->info.info_len == sizeof(*p) && p->nr_map_ids >= 3);
            p->type = BPF_PROG_TYPE_SCHED_CLS;
            p->id = 101;
            uint32_t ids[3] = {2, 3, 1};
            p->nr_map_ids = ctl.bad_ids ? 22 : 3;
            memcpy((void *)(uintptr_t)p->map_ids, ids, sizeof(ids));
            return 0;
        }
        struct bpf_map_info info = maps[fd == NEWFD ? 0 : fd-IP].info;
        if (fd == NEWFD) { info.id = 4; info.value_size = 4; }
        memcpy((void *)(uintptr_t)a->info.info, &info, sizeof(info));
        return 0;
    }
    if (cmd == BPF_OBJ_PIN) return err(EEXIST);
    int fd = (int)a->map_fd;
    if (fd == QUOTA) {
        ctl.reads++;
        uint32_t key = a->key ? *(uint32_t *)(uintptr_t)a->key : 0;
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (ctl.deny_next) return err(EIO);
            if ((int)key >= ctl.quota_count) return err(ENOENT);
            *(uint32_t *)(uintptr_t)a->next_key = ctl.repeat ? 1 : key + 1;
            return 0;
        }
        assert(cmd == BPF_MAP_LOOKUP_ELEM);
        if ((int)key == ctl.deny_lookup) return err(EACCES);
        *(uint64_t *)(uintptr_t)a->value = ((int)key == ctl.quota_nonzero) ? UINT64_MAX : 0;
        return 0;
    }
    assert(fd == IP || fd == MAC);
    const void *key = (const void *)(uintptr_t)a->key;
    struct fake_map *m = &maps[fd-IP];
    int idx = keyindex(m, key);
    if (cmd == BPF_MAP_GET_NEXT_KEY) {
        ctl.reads++;
        if (ctl.deny_next == fd) return err(EIO);
        if (++idx >= m->count) return err(ENOENT);
        memcpy((void *)(uintptr_t)a->next_key, m->data[idx].key, m->info.key_size);
        return 0;
    }
    if (cmd == BPF_MAP_LOOKUP_ELEM) {
        ctl.reads++;
        if (ctl.deny_lookup == fd) return err(EACCES);
        if (idx < 0) return err(ENOENT);
        memcpy((void *)(uintptr_t)a->value, &m->data[idx].val, sizeof(uint32_t));
        return 0;
    }
    ctl.writes++;
    if (ctl.fail_write == ctl.writes) return err(EPERM);
    if (ctl.drop_write == ctl.writes) return 0;
    if (cmd == BPF_MAP_DELETE_ELEM) {
        if (idx < 0) return err(ENOENT);
        m->data[idx] = m->data[--m->count];
        return 0;
    }
    assert(cmd == BPF_MAP_UPDATE_ELEM);
    if (idx < 0) {
        if (m->count == 256) return err(E2BIG);
        idx = m->count++;
    }
    memcpy(m->data[idx].key, key, m->info.key_size);
    memcpy(&m->data[idx].val, (const void *)(uintptr_t)a->value, sizeof(uint32_t));
    return 0;
}

static int errors;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x); errors++; } } while (0)
static int run_sync(const char *input)
{
    FILE *f = fopen("./sync_input", "w");
    assert(f);
    assert(fputs(input, f) >= 0 && !fclose(f));
    assert(freopen("./sync_input", "r", stdin));
    return cmd_sync();
}

static void test_quota(void)
{
    for (int i = 0; i <= 9; ++i) {
        int present = 0, readable, entries, nonzero;
        reset();
        ctl.quota_count = i == 0 ? 0 : i == 9 ? 257 : 2;
        if (i == 2) ctl.quota_nonzero = 2;
        if (i == 3) ctl.deny_open = QUOTA;
        if (i == 4) ctl.deny_next = 1;
        if (i == 5) ctl.deny_lookup = 2;
        if (i == 6) ctl.repeat = 1;
        if (i == 7) ctl.remount = 1;
        if (i == 8) ctl.wrong_size = 1;
        probe_tether_limit_state(&present, &readable, &entries, &nonzero, 1);
        CHECK(present == (i != 3));
        CHECK(readable == (i < 3));
        CHECK(entries == (i == 1 || i == 2 ? 2 : 0));
        CHECK(nonzero == (i == 2));
        CHECK(!ctl.writes && !ctl.unlinks);
    }
}

static void test_schema(void)
{
    test_quota();
    reset();
    CHECK(verify_program_maps(101, 1, 2, 3) == 1);
    CHECK(verify_program_maps(101, 0, 2, 3) == 1);
    CHECK(verify_program_maps(101, 4, 2, 3) == 0);
    CHECK(verify_program_maps(101, 0, 4, 3) == 0);
    CHECK(verify_program_maps(101, 0, 2, 4) == 0);
    CHECK(verify_program_maps(0, 1, 2, 3) < 0);
    ctl.bad_ids = 1;
    CHECK(verify_program_maps(101, 1, 2, 3) < 0);
    ctl.bad_ids = 0;
    ctl.deny_info = PROG;
    CHECK(verify_program_maps(101, 1, 2, 3) < 0);
    ctl.deny_info = 0;
    ctl.deny_open = PROG;
    CHECK(verify_program_maps(101, 1, 2, 3) < 0);
    CHECK(!ctl.writes && !ctl.unlinks);
    int existed = 0;
    reset();
    CHECK(get_or_pin_map(NEWFD, MAP_PIN, BPF_MAP_TYPE_HASH, 4, 4, &existed) == IP && existed);
    reset();
    ctl.deny_info = IP;
    CHECK(get_or_pin_map(NEWFD, MAP_PIN, BPF_MAP_TYPE_HASH, 4, 4, &existed) < 0 && !ctl.unlinks);
    int opened = 0;
    CHECK(count_pinned_map_entries(MAP_PIN, &opened) < 0 && !ctl.reads);
    reset();
    maps[0].info.value_size = 16;
    CHECK(get_or_pin_map(NEWFD, MAP_PIN, BPF_MAP_TYPE_HASH, 4, 4, &existed) < 0 && !ctl.unlinks);
    CHECK(cmd_update("192.0.2.1", "5") != RC_OK && !ctl.writes);
}

static void test_sync(void)
{
    const char *old = "192.0.2.1 5\n00:11:22:33:44:55 5\n";
    const char *next = "00:11:22:33:44:66 6\n192.0.2.2 6\n";
    reset();
    CHECK(run_sync(old) == RC_OK && maps[0].count == 1 && maps[1].count == 1);
    CHECK(run_sync(old) == RC_OK && ctl.writes == 2);
    CHECK(run_sync("bad 42\n") != RC_OK && maps[0].count == 1 && maps[1].count == 1);
    for (int fault = 0; fault < 8; fault++) {
        reset();
        CHECK(run_sync(old) == RC_OK);
        struct fake_map a = maps[0], b = maps[1];
        ctl.writes = 0;
        switch (fault) {
        case 0: ctl.deny_info = IP; break;
        case 1: ctl.deny_open = MAC; break;
        case 2: ctl.deny_next = IP; break;
        case 3: ctl.deny_lookup = MAC; break;
        case 4: ctl.fail_write = 1; break;
        case 5: ctl.fail_write = 4; break;
        case 6: ctl.drop_write = 1; break;
        case 7: ctl.drop_write = 4; break;
        }
        CHECK(run_sync(next) != RC_OK);
        CHECK(maps[0].count == 1 && !memcmp(&a.data[0], &maps[0].data[0], sizeof(a.data[0])));
        CHECK(maps[1].count == 1 && !memcmp(&b.data[0], &maps[1].data[0], sizeof(b.data[0])));
        if (fault < 4) CHECK(ctl.writes == 0);
        ctl.deny_open = ctl.deny_info = ctl.deny_next = ctl.deny_lookup = 0;
        CHECK(run_sync(next) == RC_OK && maps[0].count == 1 && maps[1].count == 1);
        CHECK(run_sync("") == RC_OK && maps[0].count == 0 && maps[1].count == 0);
    }
    reset();
    char bulk[8192];
    size_t off = 0;
    for (int i = 0; i < 257; i++)
        off += (size_t)snprintf(bulk+off, sizeof(bulk)-off, "192.0.%d.%d 5\n", i >> 8, i & 255);
    CHECK(run_sync(bulk) != RC_OK && ctl.writes == 0);
    bulk[off-strlen("192.0.1.0 5\n")] = '\0';
    CHECK(run_sync(bulk) == RC_OK && maps[0].count == 256);
    CHECK(run_sync(next) == RC_OK && maps[0].count == 1 && maps[1].count == 1);
    CHECK(run_sync("192.0.2.2 6\n192.0.2.2 7\n") != RC_OK && maps[0].count == 1);
    CHECK(run_sync("2001:db8::1 5\n") != RC_OK && maps[0].count == 1);
    CHECK(run_sync("00:11:22:33:44:55 5\n2001:db8::1 5\n") == RC_OK && maps[1].count == 1);
    CHECK(cmd_update("0:1:2:3:4:5", "5") != RC_OK);
    ctl.drop_write = ctl.writes + 1;
    CHECK(cmd_update("192.0.2.1", "5") != RC_OK);
    CHECK(cmd_update("192.0.2.1", "5") == RC_OK);
    ctl.drop_write = ctl.writes + 1;
    CHECK(cmd_update("192.0.2.1", "0") != RC_OK);
    CHECK(cmd_update("192.0.2.1", "0") == RC_OK);
}

int main(void)
{
    test_schema();
    test_sync();
    fprintf(stderr, "clsact map errors=%d\n", errors);
    return errors != 0;
}
