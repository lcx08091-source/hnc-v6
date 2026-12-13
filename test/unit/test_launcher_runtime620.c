/* 仅用于测试。测试脚本会在编译前重写所有数据和进程路径。 */
#ifndef _FORTIFY_SOURCE
#define _FORTIFY_SOURCE 2
#endif
#include <assert.h>
#include <sys/resource.h>
#include <sys/types.h>
static pid_t fixture_fork(void) { return 93842; }
#define fork fixture_fork
#define main isolated_launcher_main
#define kill fixture_kill
#define syscall fixture_syscall
#define write fixture_write
#include "isolated_launcher.c"
#undef write
#undef fork
#undef main
#undef kill
#undef syscall

extern ssize_t write(int fd, const void *buf, size_t size);
static int adj_mode, adj_calls, adj_fd;
ssize_t fixture_write(int fd, const void *buf, size_t size)
{
    if (!adj_mode)
        return write(fd, buf, size);
    adj_fd=fd;
    adj_calls++;
    if (adj_mode==1 && adj_calls==1) { errno=EINTR; return -1; }
    if (adj_mode==2) return 1;
    if (adj_mode==3) { errno=EACCES; return -1; }
    return write(fd, buf, size);
}

static void check_adj(void)
{
    assert(mkdir("./proc/self",0700)==0);
    assert(set_oom_score_adj("0\n")==-1 && errno==ENOENT);
    FILE *f=fopen("./proc/self/oom_score_adj","w");
    assert(f && fclose(f)==0);
    adj_mode=1;
    assert(set_oom_score_adj("-900\n")==0 && adj_calls==2);
    assert(fcntl(adj_fd,F_GETFD)<0 && errno==EBADF);
    f=fopen("./proc/self/oom_score_adj","r");
    char buf[32];
    assert(f && fgets(buf,sizeof(buf),f) && !strcmp(buf,"-900\n") && fclose(f)==0);
    adj_mode=2;
    adj_calls=0;
    assert(set_oom_score_adj("-900\n")==-1 && errno==EIO && adj_calls==1);
    assert(fcntl(adj_fd,F_GETFD)<0 && errno==EBADF);
    adj_mode=3;
    adj_calls=0;
    assert(set_oom_score_adj("0\n")==-1 && errno==EACCES && adj_calls==1);
    assert(fcntl(adj_fd,F_GETFD)<0 && errno==EBADF);
}

static int signals;
static int pidfd_mode;
static int pidfd_calls;
static int pidfd_sent;
static int last_pidfd;
static pid_t signaled_pid;
int fixture_kill(pid_t pid, int sig)
{
    assert(sig == SIGTERM || sig == SIGKILL);
    signals++;
    signaled_pid = pid;
    return 0;
}

long fixture_syscall(long number, ...)
{
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
    if (number == SYS_pidfd_open) {
        pidfd_calls++;
        if (pidfd_mode == 1 || pidfd_mode == 3) {
            if (pidfd_mode == 3) {
                FILE *f=fopen("./proc/4194000/stat","w");
                assert(f && fputs("4194000 (hnc_dpid) S 1 2 3 0 0 0 0 0 0 0 4 4 0 0 0 0 1 0 780 0\n",f)>=0);
                assert(fclose(f)==0);
            }
            last_pidfd=open("mock-pidfd", O_RDWR | O_CREAT, 0600);
            return last_pidfd;
        }
        if (pidfd_mode == 2) {
            errno = EPERM;
            return -1;
        }
    } else if (number == SYS_pidfd_send_signal) {
        assert(pidfd_mode == 1);
        pidfd_sent++;
        return 0;
    }
#else
    (void)number;
    (void)pidfd_calls;
    (void)pidfd_sent;
    (void)pidfd_mode;
    (void)last_pidfd;
#endif
    errno = ENOSYS;
    return -1;
}

static void save(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    assert(f && fputs(text, f) >= 0);
    assert(fclose(f) == 0);
}

static void expect(const char *path, const char *text)
{
    char body[128];
    FILE *f = fopen(path, "r");
    assert(f && fgets(body, sizeof(body), f));
    assert(!strcmp(body, text) && getc(f) == EOF);
    assert(fclose(f) == 0);
}

static void check_counter(void)
{
    FILE *f = fopen(CRASH_FLAG, "w");
    long long now = (long long)time(NULL);
    assert(f);
    for (int i = 0; i < 700; i++)
        fprintf(f, "%lld\n", now - 1000);
    fprintf(f, " \t%lld \r\n%lld\n%lld\n", now, now + 3, now + 500);
    assert(fclose(f) == 0);
    struct stat before, after;
    assert(!lstat(CRASH_FLAG, &before));
    assert(count_recent_crash_flags() == 2);
    assert(!lstat(CRASH_FLAG, &after) && before.st_size == after.st_size);
    update_crash_flag(0);
    assert(!lstat(CRASH_FLAG,&after) && before.st_size == after.st_size);
    save(CRASH_FLAG,"1\n");
    update_crash_flag(0);
    assert(access(CRASH_FLAG,F_OK) != 0);
    write_crash_flag();
    update_crash_flag(0);
    assert(count_recent_crash_flags() == 1);
    f=fopen(CRASH_FLAG,"w");
    assert(f);
    for (int i=0;i<700;i++)
        fprintf(f,"%lld\n",now-1000);
    fprintf(f,"%lld\n",now);
    assert(!fclose(f));
    write_crash_flag();
    assert(count_recent_crash_flags() == 2);
    assert(!lstat(CRASH_FLAG,&after) && after.st_size <= CRASH_FLAG_MAX_BYTES);
    save(CRASH_FLAG,"malformed\n");
    write_crash_flag();
    update_crash_flag(0);
    expect(CRASH_FLAG,"malformed\n");
}

static void check_marker(void)
{
    int fd = open("./run/dpid.lock", O_RDWR | O_CREAT, 0600);
    assert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    write_crash_flag();
    assert(access(CRASH_FLAG, F_OK) != 0);
    save(CRASH_FLAG,"1\n");
    update_crash_flag(0);
    expect(CRASH_FLAG,"1\n");
    assert(close(fd) == 0);
    write_crash_flag();
    assert(count_recent_crash_flags() == 1);
    assert(unlink(CRASH_FLAG) == 0);
    save("other", "1\n");
    assert(!symlink("../other", CRASH_FLAG));
    write_crash_flag();
    expect("other", "1\n");
    assert(!unlink(CRASH_FLAG));
    assert(!link("other", CRASH_FLAG));
    write_crash_flag();
    expect("other", "1\n");
}

static void check_lock(void)
{
    int fd = open("./run/dpid.lock", O_RDWR | O_CREAT, 0600);
    assert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    assert(probe_dpid_lock_free() == 0);
    assert(!close(fd));
    assert(probe_dpid_lock_free() == 1);
    assert(unlink("./run/dpid.lock") == 0);
    assert(!mkfifo("./run/dpid.lock", 0600));
    assert(probe_dpid_lock_free() < 0);
    assert(ensure_dpid_lock_free_before_spawn() == -1 && signals == 0);
    assert(!unlink("./run/dpid.lock"));
    save("./other","1\n");
    assert(!symlink("../other","./run/dpid.lock"));
    assert(probe_dpid_lock_free() < 0);
    assert(!unlink("./run/dpid.lock"));
    assert(!link("./other","./run/dpid.lock"));
    assert(probe_dpid_lock_free() < 0);
}

static void check_alias(void)
{
    save("other","12\n");
    assert(!symlink("../other", PID_GUARD));
    assert(check_singleton() < 0);
    expect("other","12\n");
    assert(!unlink(PID_GUARD));
    assert(!link("other", PID_GUARD));
    assert(check_singleton() < 0);
    expect("other","12\n");
}

static void check_pid(void)
{
    /* 调用 fork 时，另一个进程可能已抢先持有 dpid.lock。 */
    save(PID_DPID,"83412\n");
    assert(spawn_dpid()==93842);
    expect(PID_DPID,"83412\n");
    expect("./run/dpid.child.pid","93842\n");
    assert(g_child_pid==93842);
    save(PID_DPID,"123garbage\n");
    assert(read_pid_file(PID_DPID) == 0);
    assert(write_pid_file(PID_DPID, 1234) == 0);
    assert(read_pid_file(PID_DPID) == 1234);
    unlink_pid_if_match(PID_DPID, 123);
    assert(read_pid_file(PID_DPID) == 1234);
    unlink_pid_if_match(PID_DPID, 1234);
    assert(access(PID_DPID, F_OK) != 0);
    save("other","12\n");
    assert(!symlink("../other", PID_DPID));
    assert(write_pid_file(PID_DPID, 123) < 0);
    expect("other","12\n");
}

static void check_log(void)
{
    save("other","keep\n");
    assert(!symlink("../other",LOG_LAUNCHER));
    log_open();
    assert(g_log == stderr);
    log_msg("fixture");
    expect("other","keep\n");
}

static void check_fifo(void)
{
    assert(!mkfifo(CRASH_FLAG,0600));
    assert(count_recent_crash_flags() == 0);
    write_crash_flag();
    assert(!mkfifo(PID_DPID,0600));
    assert(read_pid_file(PID_DPID) == 0);
    assert(write_pid_file(PID_DPID,123) < 0);
    assert(!mkfifo(LOG_LAUNCHER,0600));
    log_open();
    assert(g_log == stderr);
}

static void check_guard(void)
{
    assert(check_singleton() == 0);
    assert(read_pid_file(PID_GUARD) == getpid());
    int fd = open(PID_GUARD,O_RDWR);
    assert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) < 0);
    assert(!close(fd));
    assert(!rename(PID_GUARD,"old"));
    save(PID_GUARD,"9999\n");
    cleanup_singleton_and_log();
    expect(PID_GUARD,"9999\n");
}

static void check_owner(void)
{
    const pid_t owner = 4194000;
    assert(!mkdir("./proc/4194000",0700));
    save(PID_DPID,"4194000\n");
    save("./proc/4194000/stat","4194000 (hnc_dpid) S 1 2 3 0 0 0 0 0 0 0 4 4 0 0 0 0 1 0 777 0\n");
    save("./proc/4194000/cmdline","hnc_dpid");
    assert(signal_orphan_dpid(SIGTERM) == 0 && signals == 0);
    assert(!symlink("./bin/hnc_dpid (deleted)", "./proc/4194000/exe"));
    assert(signal_orphan_dpid(SIGTERM) == 0 && signals == 0);
    int fd = open("./run/dpid.lock", O_RDWR | O_CREAT, 0600);
    assert(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    assert(!mkdir("./proc/4194000/fd",0700));
    assert(!mkdir("./proc/4194000/fdinfo",0700));
    assert(!symlink("../../../run/dpid.lock","./proc/4194000/fd/7"));
    save("./proc/4194000/fdinfo/7","pos:\t0\n");
    assert(signal_orphan_dpid(SIGTERM) == 0 && signals == 0);
    struct stat lock;
    char body[128];
    assert(fstat(fd,&lock) == 0);
    snprintf(body,sizeof(body),"lock:\t1: FLOCK ADVISORY WRITE 4194000 00:12:%llu 0 EOF\n",(unsigned long long)lock.st_ino);
    save("./proc/4194000/fdinfo/7","lock:\t1: FLOCK ADVISORY WRITE 4194001 00:12:1234 0 EOF\n");
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==0);
    save("./proc/4194000/fdinfo/7",body);
    assert(signal_orphan_dpid(SIGTERM) == 1 && signals == 1 && signaled_pid == owner);
    save("./proc/4194000/stat","4194000 (hnc_dpid) S 1 2 3 0 0 0 0 0 0 0 4 4 0 0 0 0 1 0 778 0\n");
    assert(signal_orphan_dpid(SIGKILL)==0 && signals==1);
    save("./proc/4194000/stat","4194000 (hnc_dpid) Z 1 2 3 0 0 0 0 0 0 0 4 4 0 0 0 0 1 0 778 0\n");
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==1);
    save("./proc/4194000/stat","4194000 (hnc_dpid) S 1 2 3 0 0 0 0 0 0 0 4 4 0 0 0 0 1 0 779 0\n");
    assert(!unlink("./proc/4194000/exe"));
    assert(!symlink("./other/bin/hnc_dpid","./proc/4194000/exe"));
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==1);
    assert(!unlink("./proc/4194000/exe"));
    assert(!symlink("./bin/hnc_dpid","./proc/4194000/exe"));
    save(PID_DPID,"123\n"); /* 错误 PID 通过已核验锁持有者恢复 */
    assert(signal_orphan_dpid(SIGTERM)==1 && signals==2 && signaled_pid==owner);
    assert(signal_orphan_dpid(SIGKILL)==1 && signals==3);
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
    assert(pidfd_calls>=3);
    pidfd_mode=1;
    assert(signal_orphan_dpid(SIGTERM)==1 && signals==3 && pidfd_sent==1);
    assert(last_pidfd>=0 && fcntl(last_pidfd,F_GETFD)<0 && errno==EBADF);
    pidfd_mode=2;
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==3 && pidfd_sent==1);
    pidfd_mode=3;
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==3 && pidfd_sent==1);
    assert(last_pidfd>=0 && fcntl(last_pidfd,F_GETFD)<0 && errno==EBADF);
    pidfd_mode=0;
#endif
    assert(!close(fd));
    assert(signal_orphan_dpid(SIGTERM)==0 && signals==3);
}

int main(int argc,char **argv)
{
    struct rlimit core = {0, 0};
    assert(setrlimit(RLIMIT_CORE, &core) == 0);
    assert(argc == 2);
    g_log=stderr;
    if (!strcmp(argv[1],"counter")) check_counter();
    else if (!strcmp(argv[1],"adj")) check_adj();
    else if (!strcmp(argv[1],"marker")) check_marker();
    else if (!strcmp(argv[1],"lock")) check_lock();
    else if (!strcmp(argv[1],"alias")) check_alias();
    else if (!strcmp(argv[1],"pid")) check_pid();
    else if (!strcmp(argv[1],"log")) check_log();
    else if (!strcmp(argv[1],"fifo")) check_fifo();
    else if (!strcmp(argv[1],"guard")) check_guard();
    else if (!strcmp(argv[1],"owner")) check_owner();
    else return 1;
    return 0;
}
