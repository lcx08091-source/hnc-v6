/*
 * hnc_launcher.c — HNC DPID 守护进程
 *
 * 功能:
 *   - fork + execv 启动 hnc_dpid
 *   - 子进程挂掉自动重启 (带 crash loop 保护)
 *   - 优雅处理 SIGTERM / SIGINT / SIGHUP
 *   - 登记自身及子进程 (dpid_guard.pid + dpid.child.pid)，持锁的 DPID 自行发布 dpid.pid
 *   - 维护 crash flag 给上游知道发生过崩溃
 *   - 检测自身重复启动 (基于 dpid_guard.pid)
 *
 * 为什么用 C:
 *   ColorOS 16 + SukiSU 上 Go runtime 的 fork+execv 路径会被内核策略拦下报 EPERM
 *   (CLONE_VM|CLONE_VFORK 触发某条 hardening rule). 标准 C fork() + execv() 100%
 *   工作. 所以 v5.3.0 引入 C launcher 替代 Go supervisor.
 *
 * 启动决策由 service.sh 完成 (基于 fork_probe 探测), 详见:
 *   - service.sh 中 LAUNCHER_CHOICE 逻辑
 *
 * Crash Loop 保护:
 *   滑动窗口 60 秒内达到 5 条记录时冷却 120 秒，之后复核并恢复监督。
 *   保护文件包含 DPID 的启动预记。一条预记不足以证明真实崩溃。
 *
 * Build:
 *   ./src/launcher/build.sh 使用 Android API 28 的 PIE 动态链接，
 *   同时支持 ARM64 与 ARMv7。
 *
 * Version: 0.1.0-rc30.12
 * Author: Claude (Anthropic AI) + Ling
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/file.h>		/* rc30.12.29: flock() for singleton lock */

/* ─── 编译期常量 ───────────────────────────────────────────────────── */

/* 编译期由 build.sh 从根目录 module.prop 自动注入 -DHNC_VERSION;
 * 保留 0.1.0- 代际前缀并嵌入模块版本。 */
#ifndef HNC_VERSION
#define HNC_VERSION             "dev"
#endif
#define VERSION                 ("0.1.0-" HNC_VERSION)

#define BIN_DPID                "/data/local/hnc/bin/hnc_dpid"
#define DPID_CONFIG             "/data/local/hnc/etc/dpi_config.json"
#define DPID_LOCK               "/data/local/hnc/run/dpid.lock"
#define PID_DPID                "/data/local/hnc/run/dpid.pid"
#define PID_CHILD               "/data/local/hnc/run/dpid.child.pid"
#define PID_GUARD               "/data/local/hnc/run/dpid_guard.pid"
#define CRASH_FLAG              "/data/local/hnc/run/dpid.crashflag"
#define LOG_LAUNCHER            "/data/local/hnc/logs/dpid_launcher.log"
#define LOG_DPID                "/data/local/hnc/logs/dpid.log"

/* 重启策略 */
#define RESTART_BACKOFF_MIN     2          /* 第一次重启等 2s */
#define RESTART_BACKOFF_MAX     30         /* 最长 30s (指数退避封顶) */
#define STABLE_RUN_RESET_SEC    30         /* 稳定运行 >=30s 后重置 backoff = 2s */
#define CRASH_WINDOW_SEC        60         /* 60s 滑动窗口 */
#define CRASH_LIMIT             5          /* 窗口内 5 次崩溃 → 进入冷却(非永久放弃) */
#define CRASH_COOLDOWN_SEC      120        /* rc12: 崩溃风暴后冷却 120s 再自愈重试 */
#define CRASH_FLAG_MAX_BYTES    4096       /* dpid.crashflag 4KB 硬上限裁剪 */

/* ─── 全局状态 ─────────────────────────────────────────────────────── */

static volatile sig_atomic_t g_shutdown = 0;
static volatile sig_atomic_t g_child_pid = 0;

/* 运行目录下的锁、标记和日志只使用单链接普通文件。避免等待管道读者，
 * 打开后再次核验 inode，所有写操作都在核验后进行，禁止 O_TRUNC。 */
static int private_path(const char *path, const struct stat *expected)
{
	struct stat st;
	return S_ISREG(expected->st_mode) && expected->st_nlink == 1 &&
	       lstat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
	       st.st_dev == expected->st_dev && st.st_ino == expected->st_ino;
}

static int regular_open(const char *path, int flags)
{
	struct stat st;
	if (lstat(path, &st) == 0) {
		if (!S_ISREG(st.st_mode) || st.st_nlink != 1) {
			errno = EINVAL;
			return -1;
		}
	} else if (errno != ENOENT) {
		return -1;
	}
	int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0 || !private_path(path, &st)) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

static int write_all(int fd, const char *body, size_t size)
{
	while (size) {
		ssize_t n = write(fd, body, size);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		body += n;
		size -= (size_t)n;
	}
	return 0;
}

/* 写失败时保留原件。新建时用 link 防止覆盖其他进程已发布的文件。 */
static int publish_marker(const char *path, const struct stat *prior,
			  const char *body, size_t size, mode_t mode)
{
	char tmp[256];
	int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%d.XXXXXX", path, (int)getpid());
	if (n < 0 || (size_t)n >= sizeof(tmp))
		return -1;
	int fd = mkstemp(tmp);
	if (fd < 0)
		return -1;
	if (prior)
		mode &= prior->st_mode;
	int ok = fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fchmod(fd, mode) == 0 &&
		 write_all(fd, body, size) == 0 && fsync(fd) == 0;
	if (close(fd) != 0)
		ok = 0;
	int result = -1;
	if (ok) {
		if (!prior)
			result = link(tmp, path);
		else if (private_path(path, prior))
			result = rename(tmp, path);
	}
	if (!prior || result != 0)
		(void)unlink(tmp);
	return result;
}

/* ─── 日志 ─────────────────────────────────────────────────────────── */

static FILE *g_log = NULL;

static void log_open(void)
{
	/* v5.12: "e" = O_CLOEXEC。旧 "a" 打开的日志 fd 会被每个 fork+execv 出来的
	 * hnc_dpid 继承, dpid 全程无意义地持有 launcher 日志 fd。 */
	int fd = regular_open(LOG_LAUNCHER, O_WRONLY | O_CREAT | O_APPEND);
	g_log = fd >= 0 ? fdopen(fd, "a") : NULL;
	if (fd >= 0 && !g_log)
		close(fd);
	if (g_log == NULL)
		g_log = stderr;
	setvbuf(g_log, NULL, _IOLBF, 0);
}

static void log_msg(const char *fmt, ...)
{
	char tbuf[32];
	time_t now = time(NULL);
	struct tm tm;
	va_list ap;

	if (g_log == NULL)
		log_open();

	localtime_r(&now, &tm);
	strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm);

	fprintf(g_log, "[%s] [LAUNCHER] ", tbuf);
	va_start(ap, fmt);
	vfprintf(g_log, fmt, ap);
	va_end(ap);
	fputc('\n', g_log);
}

/* ─── 文件操作与进程加固 helpers ───────────────────────────────────── */

/* procfs 将每次写入解释为一个完整数值。短写后不能单独追加数字后缀。 */
static int set_oom_score_adj(const char *val)
{
	int fd;
	do {
		fd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0)
		return -1;
	const size_t len = strlen(val);
	ssize_t n;
	do {
		n = write(fd, val, len);
	} while (n < 0 && errno == EINTR);
	if (n < 0 || (size_t)n != len) {
		int err = n < 0 ? errno : EIO;
		close(fd);
		errno = err;
		return -1;
	}
	return close(fd);
}

static int write_pid_file(const char *path, pid_t pid)
{
	struct stat st;
	int exists = lstat(path, &st) == 0;
	if ((!exists && errno != ENOENT) || (exists && !private_path(path, &st)) || pid <= 0)
		return -1;
	char body[32];
	int n = snprintf(body, sizeof(body), "%d\n", (int)pid);
	if (n <= 0 || (size_t)n >= sizeof(body))
		return -1;
	return publish_marker(path, exists ? &st : NULL, body, (size_t)n, 0644);
}

static pid_t read_pid_file(const char *path)
{
	int fd = regular_open(path, O_RDONLY);
	if (fd < 0)
		return 0;
	char buf[64];
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0 || (size_t)n == sizeof(buf) - 1 || memchr(buf, '\0', (size_t)n))
		return 0;
	buf[n] = '\0';
	char *end;
	errno = 0;
	long pid = strtol(buf, &end, 10);
	if (errno || end == buf || pid <= 0 || pid > 4194304L)
		return 0;
	return end[strspn(end, " \t\r\n")] == '\0' ? (pid_t)pid : 0;
}

/* ─── 单实例保护 (flock + fstat/stat inode 校验防 unlink 孤岛双实例) ── */

static int g_lock_fd = -1;

static int check_singleton(void)
{
	int attempt;

	for (attempt = 0; attempt < 4; attempt++) {
		int fd = regular_open(PID_GUARD, O_CREAT | O_RDWR);
		if (fd < 0) {
			log_msg("cannot open %s: errno=%d %s",
				PID_GUARD, errno, strerror(errno));
			return -1;
		}
		if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
			pid_t existing = read_pid_file(PID_GUARD);
			log_msg("another launcher running (PID=%d), exiting",
				(int)existing);
			close(fd);
			return -1;
		}

		struct stat st_fd;
		if (fstat(fd, &st_fd) != 0 || !private_path(PID_GUARD, &st_fd)) {
			close(fd);
			continue; /* 旧实例退出瞬间刚 unlink 了该孤岛 inode, 重试当前路径 */
		}

		if (ftruncate(fd, 0) < 0) {
			log_msg("ftruncate %s failed: errno=%d %s",
				PID_GUARD, errno, strerror(errno));
			close(fd);
			return -1;
		}
		char buf[32];
		int n = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
		if (n <= 0 || write_all(fd, buf, (size_t)n) != 0 || !private_path(PID_GUARD, &st_fd)) {
			log_msg("write pid to %s failed: errno=%d %s",
				PID_GUARD, errno, strerror(errno));
			close(fd);
			return -1;
		}
		/* fd 不 close — 持续持有 flock 直到进程退出 */
		g_lock_fd = fd;
		return 0;
	}

	log_msg("failed to acquire stable inode lock on %s", PID_GUARD);
	return -1;
}

static void cleanup_singleton_and_log(void)
{
	if (g_lock_fd >= 0) {
		struct stat st_fd;
		if (fstat(g_lock_fd, &st_fd) == 0 && private_path(PID_GUARD, &st_fd)) {
			unlink(PID_GUARD);
		}
		close(g_lock_fd);
		g_lock_fd = -1;
	}
	if (g_log != NULL && g_log != stderr) {
		fclose(g_log);
		g_log = NULL;
	}
}

/* ─── Crash loop 保护 ─────────────────────────────────────────────── */

struct crash_tracker {
	int64_t timestamps[CRASH_LIMIT];
	int count;
};

static void crash_tracker_init(struct crash_tracker *t)
{
	memset(t, 0, sizeof(*t));
}

static int64_t mono_sec(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (int64_t)ts.tv_sec;
	return (int64_t)time(NULL);
}

static int crash_tracker_record(struct crash_tracker *t)
{
	int64_t now = mono_sec();
	int kept = 0;
	int i;

	/* 1. 压缩: 把窗口内的留下, 窗口外的丢掉 (CLOCK_MONOTONIC 防 NTP 跳变) */
	for (i = 0; i < t->count; i++) {
		if (now >= t->timestamps[i] &&
		    now - t->timestamps[i] <= (int64_t)CRASH_WINDOW_SEC)
			t->timestamps[kept++] = t->timestamps[i];
	}

	/* 2. 追加当前崩溃 (数组满了就丢最老的, 用 memmove 保留语义) */
	if (kept >= CRASH_LIMIT) {
		memmove(&t->timestamps[0], &t->timestamps[1],
			sizeof(int64_t) * (CRASH_LIMIT - 1));
		t->timestamps[CRASH_LIMIT - 1] = now;
		t->count = CRASH_LIMIT;
	} else {
		t->timestamps[kept++] = now;
		t->count = kept;
	}

	return t->count >= CRASH_LIMIT;
}

/* 与 DPID 共用已有的实例锁，持锁的存活服务独占写入。 */
static int try_dpid_lock(int create)
{
	int fd = regular_open(DPID_LOCK, O_RDWR | (create ? O_CREAT : 0));
	if (fd < 0)
		return -1;
	if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
		int saved = errno;
		close(fd);
		errno = saved;
		return -1;
	}
	struct stat st;
	if (fstat(fd, &st) != 0 || !private_path(DPID_LOCK, &st)) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

/* 1=可用，0=锁忙，-1=无法核验。未知状态不触发进程接管。 */
static int probe_dpid_lock_free(void)
{
	int fd = try_dpid_lock(0);
	if (fd < 0) {
		if (errno == ENOENT)
			return 1;
		return errno == EWOULDBLOCK || errno == EAGAIN ? 0 : -1;
	}
	close(fd);
	return 1;
}

struct crash_snapshot {
	struct stat original;
	int exists;
	int recent;
	int invalid;
	size_t len;
	char body[CRASH_FLAG_MAX_BYTES + 1];
};

/* 保留完整的尾部记录，解析与 Go 一致。读取绝不裁切源文件，
 * 混有损坏行时仍计入可核验的保护记录，但禁止用不完整的结果覆盖原件。 */
static int read_crash_snapshot(struct crash_snapshot *s, long long now)
{
	memset(s, 0, sizeof(*s));
	int fd = regular_open(CRASH_FLAG, O_RDONLY);
	if (fd < 0)
		return errno == ENOENT ? 0 : -1;
	s->exists = 1;
	if (fstat(fd, &s->original) != 0 || s->original.st_size < 0) {
		close(fd);
		return -1;
	}
	char tail[CRASH_FLAG_MAX_BYTES + 2];
	off_t offset = s->original.st_size - (off_t)(sizeof(tail) - 1);
	if (offset < 0)
		offset = 0;
	ssize_t n = pread(fd, tail, sizeof(tail) - 1, offset);
	close(fd);
	if (n < 0 || n != s->original.st_size - offset || !private_path(CRASH_FLAG, &s->original))
		return -1;
	tail[n] = '\0';
	char *p = tail, *end = tail + n;
	if (n > CRASH_FLAG_MAX_BYTES) {
		p = memchr(tail, '\n', (size_t)n);
		if (!p || ++p == end)
			return -1;
	}
	while (p < end) {
		char *stop = memchr(p, '\n', (size_t)(end - p));
		if (!stop)
			stop = end;
		char *line = p;
		p = stop == end ? end : stop + 1;
		if (memchr(line, '\0', (size_t)(stop - line))) {
			s->invalid = 1;
			continue;
		}
		*stop = '\0';
		line += strspn(line, " \t\r");
		if (!*line)
			continue;
		char *endp;
		errno = 0;
		long long ts = strtoll(line, &endp, 10);
		if (errno != 0 || endp == line || endp[strspn(endp, " \t\r")] ||
		    ts <= 0 || ts > now + 5) {
			s->invalid = 1;
			continue;
		}
		if (now - ts > CRASH_WINDOW_SEC)
			continue;
		s->recent++;
		size_t left = sizeof(s->body) - s->len;
		int written = snprintf(s->body + s->len, left, "%lld\n", ts);
		if (written < 0 || (size_t)written >= left)
			s->invalid = 1;
		else
			s->len += (size_t)written;
	}
	return 0;
}

static void update_crash_flag(int arm)
{
	int lock = try_dpid_lock(1);
	if (lock < 0) {
		log_msg("protection marker unchanged: dpid.lock busy or unverified");
		return;
	}
	struct crash_snapshot s;
	long long now = (long long)time(NULL);
	if (now <= 0 || read_crash_snapshot(&s, now) != 0 || s.invalid) {
		log_msg("protection marker unchanged: invalid data or unsafe path");
	} else if (arm) {
		size_t left = sizeof(s.body) - s.len;
		int n = snprintf(s.body + s.len, left, "%lld\n", now);
		if (n <= 0 || (size_t)n >= left ||
		    publish_marker(CRASH_FLAG, s.exists ? &s.original : NULL,
				   s.body, s.len + (size_t)n, 0600) != 0)
			log_msg("could not publish protection marker");
	} else if (s.exists && !s.recent && private_path(CRASH_FLAG, &s.original)) {
		if (unlink(CRASH_FLAG) < 0 && errno != ENOENT)
			log_msg("could not clear expired protection marker");
	}
	close(lock);
}

static void write_crash_flag(void)
{
	update_crash_flag(1);
}

static int count_recent_crash_flags(void)
{
	struct crash_snapshot s;
	if (read_crash_snapshot(&s, (long long)time(NULL)) != 0) {
		log_msg("protection records unavailable");
		return 0;
	}
	return s.recent;
}

static void cooldown_sleep(int sec)
{
	int waited = 0;
	while (waited < sec && !g_shutdown) {
		sleep(1);
		waited++;
	}
}

/* ─── Signal 处理 ─────────────────────────────────────────────────── */

static void on_term_signal(int sig)
{
	int saved_errno = errno;
	pid_t cpid;
	(void)sig;
	g_shutdown = 1;
	cpid = (pid_t)g_child_pid;
	if (cpid > 0)
		kill(cpid, SIGTERM);
	errno = saved_errno;
}

static void on_child_signal(int sig)
{
	/* SIGCHLD 不在主循环里 reap, 让 waitpid 在主循环阻塞 */
	(void)sig;
}

static int install_signal_handlers(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_term_signal;
	sigemptyset(&sa.sa_mask);
	sigaddset(&sa.sa_mask, SIGTERM);
	sigaddset(&sa.sa_mask, SIGINT);
	sigaddset(&sa.sa_mask, SIGHUP);
	/* 不要 SA_RESTART, 让 waitpid 被信号打断 */
	if (sigaction(SIGTERM, &sa, NULL) < 0 ||
	    sigaction(SIGINT, &sa, NULL) < 0 ||
	    sigaction(SIGHUP, &sa, NULL) < 0)
		return -1;

	sigemptyset(&sa.sa_mask);
	sa.sa_handler = on_child_signal;
	if (sigaction(SIGCHLD, &sa, NULL) < 0)
		return -1;

	/* SIGPIPE 忽略 (写日志文件时如果磁盘满可能触发) */
	sa.sa_handler = SIG_IGN;
	sigaction(SIGPIPE, &sa, NULL);

	return 0;
}

/* ─── DPID 子进程 ─────────────────────────────────────────────────── */

static int dup2_nocloexec(int fd, int target)
{
	if (fd == target) {
		int fl = fcntl(target, F_GETFD);
		if (fl < 0)
			return -1;
		if (fl & FD_CLOEXEC) {
			if (fcntl(target, F_SETFD, fl & ~FD_CLOEXEC) < 0)
				return -1;
		}
		return target;
	}
	return dup2(fd, target);
}

static void close_inherited_fds(void)
{
	DIR *dir = opendir("/proc/self/fd");
	if (dir != NULL) {
		int dfd = dirfd(dir);
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			char *endp = NULL;
			long fd;
			if (de->d_name[0] < '0' || de->d_name[0] > '9')
				continue;
			errno = 0;
			fd = strtol(de->d_name, &endp, 10);
			if (errno != 0 || endp == de->d_name || *endp != '\0')
				continue;
			if (fd > STDERR_FILENO && fd != (long)dfd && fd <= 1048576L)
				(void)close((int)fd);
		}
		closedir(dir);
		return;
	}
	long max_fd = sysconf(_SC_OPEN_MAX);
	if (max_fd < 0 || max_fd > 4096)
		max_fd = 1024;
	for (long fd = STDERR_FILENO + 1; fd < max_fd; fd++)
		(void)close((int)fd);
}

static void unlink_pid_if_match(const char *path, pid_t expected_pid)
{
	if (expected_pid <= 0)
		return;
	struct stat prior;
	if (lstat(path, &prior) == 0 && read_pid_file(path) == expected_pid && private_path(path, &prior))
		unlink(path);
}

/* 只有同一个 HNC 映像、同一代进程且实际持有当前 dpid.lock 写锁时，
 * 才能对遗留实例发信号。无法读取内核证据时等待，不按 comm 或 argv 猜测。 */
struct dpid_owner {
	pid_t pid;
	unsigned long long start;
	dev_t device;
	ino_t inode;
};

static int read_proc_text(const char *path, char *buf, size_t size)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		return 0;
	ssize_t n = read(fd, buf, size - 1);
	close(fd);
	if (n <= 0 || (size_t)n == size - 1 || memchr(buf, '\0', (size_t)n))
		return 0;
	buf[n] = '\0';
	return 1;
}

/* /proc/<pid>/stat 第 22 字段为启动 tick。comm 可含空格及右括号。 */
static unsigned long long process_start(pid_t pid)
{
	char path[64], buf[4096];
	snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
	if (!read_proc_text(path, buf, sizeof(buf)))
		return 0;
	char *p = strrchr(buf, ')');
	if (!p || p[1] != ' ' || !p[2] || strchr("ZXx", p[2]))
		return 0;
	p += 2;
	for (int field = 3; field < 22; field++) {
		p = strchr(p, ' ');
		if (!p)
			return 0;
		p += strspn(p, " ");
	}
	if (*p < '0' || *p > '9')
		return 0;
	char *end;
	errno = 0;
	unsigned long long start = strtoull(p, &end, 10);
	return !errno && (*end == ' ' || *end == '\n' || *end == '\0') ? start : 0;
}

static int fd_holds_lock(pid_t pid, const char *fd_name, const struct stat *lock)
{
	char path[96], buf[2048];
	struct stat st;
	size_t len = strspn(fd_name, "0123456789");
	if (!len || len > 10 || fd_name[len])
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/fd/%.10s", (int)pid, fd_name);
	if (stat(path, &st) != 0 || st.st_dev != lock->st_dev || st.st_ino != lock->st_ino)
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/fdinfo/%.10s", (int)pid, fd_name);
	if (!read_proc_text(path, buf, sizeof(buf)))
		return 0;
	char *save = NULL;
	for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		long owner;
		unsigned long long inode;
		if (sscanf(line, "lock: %*u: FLOCK ADVISORY WRITE %ld %*x:%*x:%llu",
			   &owner, &inode) == 2 && owner == (long)pid && inode == (unsigned long long)lock->st_ino)
			return 1;
	}
	return 0;
}

static int identify_dpid_owner(pid_t pid, struct dpid_owner *owner)
{
	if (pid <= 1 || pid == getpid())
		return 0;
	char path[64], exe[256];
	snprintf(path, sizeof(path), "/proc/%d/exe", (int)pid);
	ssize_t n = readlink(path, exe, sizeof(exe) - 1);
	if (n <= 0 || (size_t)n == sizeof(exe) - 1)
		return 0;
	exe[n] = '\0';
	if (strcmp(exe, BIN_DPID) && strcmp(exe, BIN_DPID " (deleted)"))
		return 0;
	struct stat lock;
	unsigned long long start = process_start(pid);
	if (!start || lstat(DPID_LOCK, &lock) != 0 || !private_path(DPID_LOCK, &lock))
		return 0;
	snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
	DIR *dir = opendir(path);
	if (!dir)
		return 0;
	struct dirent *de;
	int found = 0;
	while ((de = readdir(dir)) != NULL) {
		if (fd_holds_lock(pid, de->d_name, &lock)) {
			found = 1;
			break;
		}
	}
	closedir(dir);
	if (!found || !private_path(DPID_LOCK, &lock) || probe_dpid_lock_free() != 0 || process_start(pid) != start)
		return 0;
	*owner = (struct dpid_owner){pid, start, lock.st_dev, lock.st_ino};
	return 1;
}

static int same_owner(const struct dpid_owner *a, const struct dpid_owner *b)
{
	return a->pid == b->pid && a->start == b->start && a->device == b->device && a->inode == b->inode;
}

static int signal_verified_owner(const struct dpid_owner *expected, int sig)
{
	int fd = -1, result = -1;
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
	fd = (int)syscall(SYS_pidfd_open, expected->pid, 0);
	if (fd < 0 && errno != ENOSYS)
		return 0;
#endif
	struct dpid_owner current;
	if (identify_dpid_owner(expected->pid, &current) && same_owner(&current, expected)) {
#if defined(SYS_pidfd_open) && defined(SYS_pidfd_send_signal)
		if (fd >= 0)
			result = (int)syscall(SYS_pidfd_send_signal, fd, sig, NULL, 0);
		else
#endif
			/* 旧内核没有 pidfd，只在再次核实实例和写锁后使用原有接口。 */
			result = kill(expected->pid, sig);
	}
	if (fd >= 0)
		close(fd);
	if (result == 0)
		log_msg("sent signal %d to verified dpid lock owner pid=%d", sig, (int)expected->pid);
	return result == 0;
}

static int signal_orphan_dpid(int sig)
{
	static struct dpid_owner requested;
	/* 升级处理只针对曾经收到本轮 TERM 的实例。旧 PID 已复用时不得换目标。 */
	if (sig == SIGKILL)
		return requested.pid > 1 && signal_verified_owner(&requested, sig);
	if (sig != SIGTERM)
		return 0;
	memset(&requested, 0, sizeof(requested));
	struct dpid_owner owner;
	pid_t p = read_pid_file(PID_DPID);
	int found = identify_dpid_owner(p, &owner);
	if (!found) {
		DIR *dir = opendir("/proc");
		if (!dir)
			return 0;
		struct dirent *de;
		while ((de = readdir(dir)) != NULL) {
			char *endp;
			if (de->d_name[0] < '1' || de->d_name[0] > '9')
				continue;
			errno = 0;
			long v = strtol(de->d_name, &endp, 10);
			if (errno || *endp || v <= 1 || v > 4194304L || (pid_t)v == p)
				continue;
			if (identify_dpid_owner((pid_t)v, &owner)) {
				found = 1;
				break;
			}
		}
		closedir(dir);
	}
	if (found && signal_verified_owner(&owner, sig)) {
		requested = owner;
		return 1;
	}
	return 0;
}

/* fork 新 dpid 之前非阻塞探测 dpid.lock:
 * 若已有存活旧 dpid 持锁, 先发 SIGTERM 等其优雅落盘释锁后再启动新实例,
 * 返回: 0=锁已空闲可启动, 1=收到 g_shutdown 中断, -1=锁仍被占用暂缓启动 */
static int ensure_dpid_lock_free_before_spawn(void)
{
	int waited;

	int status = probe_dpid_lock_free();
	if (status != 0)
		return status > 0 ? 0 : -1;

	log_msg("dpid.lock is held by an existing dpid instance; requesting graceful release");
	(void)signal_orphan_dpid(SIGTERM);

	for (waited = 0; waited < 100; waited++) {	/* 100 × 100ms = 10s */
		if (g_shutdown)
			return 1;
		status = probe_dpid_lock_free();
		if (status < 0)
			return -1;
		if (status > 0) {
			log_msg("existing dpid released dpid.lock after %dms", waited * 100);
			return 0;
		}
		usleep(100 * 1000);
	}

	if (g_shutdown)
		return 1;

	log_msg("existing dpid did not release dpid.lock in 10s; escalating to SIGKILL");
	(void)signal_orphan_dpid(SIGKILL);
	for (waited = 0; waited < 20; waited++) {	/* 20 × 100ms = 2s */
		if (g_shutdown)
			return 1;
		status = probe_dpid_lock_free();
		if (status < 0)
			return -1;
		if (status > 0) {
			log_msg("dpid.lock freed after SIGKILL");
			return 0;
		}
		usleep(100 * 1000);
	}

	return probe_dpid_lock_free() == 1 ? 0 : -1;
}

/*
 * 启动 dpid. 返回 pid (子进程), 失败返回 -1.
 * 标准输出和标准错误重定向到 dpid.log.
 */
static pid_t spawn_dpid(void)
{
	pid_t pid;

	log_msg("bin_dpid=%s", BIN_DPID);
	log_msg("dpid_config=%s", DPID_CONFIG);

	pid = fork();
	if (pid < 0) {
		log_msg("fork failed: errno=%d %s", errno, strerror(errno));
		return -1;
	}

	if (pid == 0) {
		/* 子进程恢复默认 oom_score_adj=0 (不继承守护进程 -900 免死金牌) */
		if (set_oom_score_adj("0\n") < 0)
			log_msg("dpid oom_score_adj reset unavailable: errno=%d", errno);

		struct sigaction sa_dfl;
		sigset_t empty_mask;
		memset(&sa_dfl, 0, sizeof(sa_dfl));
		sa_dfl.sa_handler = SIG_DFL;
		sigemptyset(&sa_dfl.sa_mask);
		sigaction(SIGPIPE, &sa_dfl, NULL);
		sigemptyset(&empty_mask);
		sigprocmask(SIG_SETMASK, &empty_mask, NULL);

		int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
		if (null_fd >= 0) {
			(void)dup2_nocloexec(null_fd, STDIN_FILENO);
			if (null_fd != STDIN_FILENO)
				close(null_fd);
		}

		int fd = regular_open(LOG_DPID, O_WRONLY | O_CREAT | O_APPEND);
		if (fd >= 0) {
			(void)dup2_nocloexec(fd, STDOUT_FILENO);
			(void)dup2_nocloexec(fd, STDERR_FILENO);
			if (fd != STDOUT_FILENO && fd != STDERR_FILENO)
				close(fd);
		}

		close_inherited_fds();

		char *const dpid_argv[] = {
			(char *)"hnc_dpid",
			(char *)"-config",
			(char *)DPID_CONFIG,
			NULL,
		};
		execv(BIN_DPID, dpid_argv);

		fprintf(stderr, "execv failed: errno=%d %s\n", errno, strerror(errno));
		_exit(127);
	}

	/* fork 成功时子进程尚未取得 dpid.lock。不得覆盖现有持有者的登记。 */
	if (write_pid_file(PID_CHILD, pid) != 0 && read_pid_file(PID_CHILD) != pid)
		log_msg("could not publish verified %s", PID_CHILD);
	g_child_pid = pid;
	log_msg("dpid spawned, pid=%d", (int)pid);
	return pid;
}

/* 等待子进程退出. 返回 0=干净退出, 1=异常退出, -1=waitpid 错误 */
static int wait_dpid(pid_t pid, int *out_rc, int *out_signum)
{
	int status;
	pid_t r;

	*out_rc = 0;
	*out_signum = 0;

	for (;;) {
		if (g_shutdown)
			return -1;
		r = waitpid(pid, &status, 0);
		if (r < 0) {
			if (errno == EINTR) {
				if (g_shutdown)
					return -1;
				continue;
			}
			log_msg("waitpid failed: errno=%d %s", errno, strerror(errno));
			return -1;
		}
		break;
	}

	g_child_pid = 0;
	unlink_pid_if_match(PID_CHILD, pid); /* 仅清理 launcher 登记的本次子进程 */

	if (WIFEXITED(status)) {
		int rc = WEXITSTATUS(status);
		*out_rc = rc;
		if (rc == 0) {
			log_msg("dpid pid=%d exited cleanly (rc=0)", (int)pid);
			return 0;
		}
		log_msg("dpid pid=%d exited with rc=%d", (int)pid, rc);
		return 1;
	}

	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		*out_signum = sig;
		log_msg("dpid pid=%d killed by signal %d", (int)pid, sig);
		return 1;
	}

	log_msg("dpid pid=%d exited abnormally (status=0x%x)", (int)pid, status);
	return 1;
}

/* ─── 主循环 ──────────────────────────────────────────────────────── */

static int run_supervise_loop(void)
{
	struct crash_tracker crashes;
	struct crash_tracker fork_fails;
	int backoff = RESTART_BACKOFF_MIN;

	crash_tracker_init(&crashes);
	crash_tracker_init(&fork_fails);

	while (!g_shutdown) {
		pid_t pid;
		int rc, signum, abnormal, lock_st;
		int64_t spawn_mono;

		lock_st = ensure_dpid_lock_free_before_spawn();
		if (lock_st > 0 || g_shutdown)
			break;
		if (lock_st < 0) {
			log_msg("dpid.lock still busy; retrying after %ds backoff without clobbering %s",
				backoff, PID_DPID);
			cooldown_sleep(backoff);
			if (g_shutdown)
				break;
			if (backoff < RESTART_BACKOFF_MAX) {
				backoff *= 2;
				if (backoff > RESTART_BACKOFF_MAX)
					backoff = RESTART_BACKOFF_MAX;
			}
			continue;
		}

		spawn_mono = mono_sec();

		/* 启动 dpid */
		pid = spawn_dpid();
		if (pid < 0) {
			log_msg("fork failed (errno=%d), retrying after %ds backoff",
				errno, backoff);
			if (crash_tracker_record(&fork_fails)) {
				log_msg("FORK_LOOP: %d fork failures in %ds; cooling down %ds then self-healing "
					"(no permanent give-up)",
					CRASH_LIMIT, CRASH_WINDOW_SEC, CRASH_COOLDOWN_SEC);
				write_crash_flag();
				cooldown_sleep(CRASH_COOLDOWN_SEC);
				if (g_shutdown)
					break;
				update_crash_flag(0);
				crash_tracker_init(&fork_fails);
				backoff = RESTART_BACKOFF_MIN;
				continue;
			}
			if (g_shutdown)
				break;
			sleep((unsigned int)backoff);
			if (g_shutdown)
				break;
			if (backoff < RESTART_BACKOFF_MAX) {
				backoff *= 2;
				if (backoff > RESTART_BACKOFF_MAX)
					backoff = RESTART_BACKOFF_MAX;
			}
			continue;
		}

		if (g_shutdown) {
			kill(pid, SIGTERM);
			break;
		}

		/* 等子进程退出 */
		abnormal = wait_dpid(pid, &rc, &signum);
		if (abnormal < 0) {
			/* waitpid 错误或被 shutdown 打断 */
			break;
		}

		if (g_shutdown)
			break;

		/* 子进程已稳定运行 >=30s, 重置指数退避为初始 2s */
		if (mono_sec() - spawn_mono >= (int64_t)STABLE_RUN_RESET_SEC)
			backoff = RESTART_BACKOFF_MIN;

		if (abnormal == 0) {
			log_msg("dpid exited rc=0 without supervisor shutdown "
				"(external SIGTERM / stale guard?); treating as unexpected, restarting");
		}

		/* 异常退出 或 意外的 rc=0 — 记崩溃, 检查 loop 保护 */
		if (crash_tracker_record(&crashes)) {
			log_msg("CRASH_LOOP: %d crashes in %ds; cooling down %ds then self-healing "
				"(no permanent give-up)",
				CRASH_LIMIT, CRASH_WINDOW_SEC, CRASH_COOLDOWN_SEC);
			if (count_recent_crash_flags() == 0)
				write_crash_flag();
			cooldown_sleep(CRASH_COOLDOWN_SEC);
			if (g_shutdown)
				break;
			update_crash_flag(0);
			crash_tracker_init(&crashes);
			backoff = RESTART_BACKOFF_MIN;
			continue;
		}

		/* 重启 */
		log_msg("restarting dpid in %ds...", backoff);
		sleep((unsigned int)backoff);
		if (g_shutdown)
			break;
		if (backoff < RESTART_BACKOFF_MAX) {
			backoff *= 2;
			if (backoff > RESTART_BACKOFF_MAX)
				backoff = RESTART_BACKOFF_MAX;
		}
	}

	log_msg("shutting down (signal received)");

	/* 如果子进程还在, 等它退 */
	if (g_child_pid > 0) {
		int status;
		int waited;
		pid_t cpid = (pid_t)g_child_pid;
		log_msg("waiting for dpid pid=%d to exit", (int)cpid);
		kill(cpid, SIGTERM);
		for (waited = 0; waited < 100; waited++) {	/* 100 × 100ms = 10s */
			pid_t r = waitpid(cpid, &status, WNOHANG);
			if (r == cpid || (r < 0 && errno != EINTR))
				break;
			usleep(100 * 1000);
		}
		if (waited >= 100) {
			log_msg("dpid pid=%d did not exit in 10s, SIGKILL", (int)cpid);
			kill(cpid, SIGKILL);
			while (waitpid(cpid, &status, 0) < 0 && errno == EINTR)
				;
		}
		g_child_pid = 0;
		unlink_pid_if_match(PID_CHILD, cpid);
	}

	return 0;
}

/* ─── main ────────────────────────────────────────────────────────── */

static void print_usage(const char *argv0)
{
	fprintf(stdout,
		"hnc_launcher %s — HNC DPID supervisor\n"
		"\n"
		"Usage: %s [--version] [--help]\n"
		"\n"
		"Runs in foreground (under nohup). Supervises %s, restarting it\n"
		"after unexpected exits with exponential backoff. Exits on TERM/INT/HUP.\n"
		"After %d crashes in %ds, it cools down and resumes supervision.\n"
		"\n"
		"Files:\n"
		"  pid file:    %s (self)\n"
		"               %s (dpid)\n"
		"  log file:    %s\n"
		"  protection:  %s (includes worker startup markers)\n",
		VERSION, argv0, BIN_DPID,
		CRASH_LIMIT, CRASH_WINDOW_SEC,
		PID_GUARD, PID_DPID, LOG_LAUNCHER, CRASH_FLAG);
}

int main(int argc, char **argv)
{
	int i;
	int recent_crashes;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--version") == 0) {
			printf("hnc_launcher %s\n", VERSION);
			return 0;
		}
		if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
			print_usage(argv[0]);
			return 0;
		}
		fprintf(stderr, "unknown argument: %s\n", argv[i]);
		print_usage(argv[0]);
		return 2;
	}

	log_open();
	log_msg("hnc_launcher %s starting (pid=%d)", VERSION, (int)getpid());

	/* 单实例检查 */
	if (check_singleton() < 0) {
		if (g_log != NULL && g_log != stderr)
			fclose(g_log);
		return 1;
	}

	/* 守护进程自身写 oom_score_adj=-900 防 LMKD 误杀 (子进程在 fork 后重置为 0) */
	if (set_oom_score_adj("-900\n") < 0)
		log_msg("launcher oom_score_adj unavailable: errno=%d", errno);

	if (install_signal_handlers() < 0) {
		log_msg("failed to install signal handlers: errno=%d %s",
			errno, strerror(errno));
		cleanup_singleton_and_log();
		return 1;
	}

	recent_crashes = count_recent_crash_flags();
	if (recent_crashes >= CRASH_LIMIT) {
		log_msg("crashflag storm active (%s, recent=%d >= %d in %ds); cooling down %ds "
			"then resuming supervision (self-heal, no permanent observe)",
			CRASH_FLAG, recent_crashes, CRASH_LIMIT, CRASH_WINDOW_SEC, CRASH_COOLDOWN_SEC);
		cooldown_sleep(CRASH_COOLDOWN_SEC);
		if (g_shutdown) {
			log_msg("crashflag cooldown interrupted by signal; exiting");
			cleanup_singleton_and_log();
			return 0;
		}
		update_crash_flag(0);
	}

	int rc = run_supervise_loop();
	cleanup_singleton_and_log();
	return rc;
}
