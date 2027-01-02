// HNC httpd — 本机 WebUI(127.0.0.1:8444)+ 远程访问(:8443 HTTPS / :8080 跳转)
//
// 部署约定:
//
//	二进制位于 $HNC_DIR/daemon/hnc_httpd/hnc_httpd
//	service.sh 开机拉起、Go 看门狗挂了重拉, 两处参数相同(只有 -hnc-dir)
//	远程端口按 rules.json 的 remote_enabled 由本进程自己开关(remote_listener.go)
//	pid 文件 $HNC_DIR/run/httpd.pid
//	证书 $HNC_DIR/data/httpd_cert.pem + httpd_key.pem (首次自签)
//	日志 $HNC_DIR/logs/httpd.log
//
// 安全不变量:
//   - 远程端口只绑 0.0.0.0 / 私网 IP / loopback, 绝不绑公网 IP 或 ::(validateBindAddress)
//   - 远程客户端默认拒绝, 要 cookie(rc30.12.18); 本机 loopback 走 X-HNC-Local-Admin
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/tzlocal"
)

var (
	flagBind         = flag.String("bind", "auto", "remote listener address: auto (0.0.0.0 while rules.json remote_enabled=true) | <private IPv4> | none")
	flagPort         = flag.Int("port", 8443, "HTTPS port")
	flagHTTPPort     = flag.Int("http-port", 8080, "HTTP port for redirect to HTTPS (0 = disable)")
	flagLoopbackPort = flag.Int("loopback-port", 8444, "loopback plain HTTP port for local KSU WebUI (0 = disable)")
	flagHNCDir       = flag.String("hnc-dir", "/data/local/hnc", "HNC installation root")
	flagNoTLS        = flag.Bool("no-tls", false, "disable TLS (for local development only)")
	flagVersion      = flag.Bool("version", false, "print version and exit")
	flagDPIRules     = flag.String("dpi-rules-update", "", "仅检查或更新 DPI 规则 (check | install)，执行后退出")

	// 离线维护与常驻服务共用实例锁。
	flagRescueRun      = flag.Bool("rescue-run", false, "verify and migrate legacy runtime snapshots, then exit")
	flagCleanupTun0    = flag.Bool("cleanup-tun0", false, "release verified VPN coexistence rules and exit")
	flagRecoverRadio   = flag.Bool("recover-radio", false, "reconcile a pending local radio trial and exit")
	flagRecoverBackup  = flag.Bool("recover-backup", false, "recover interrupted backup and exit")
	flagRollbackConfig = flag.String("rollback-config", "", "snapshot or restore upgrade configuration and exit")
)

// rc5.1.1 修 X-G2: 之前硬编码 "v4.1.0-rc3.1.14", 每次发版都要手动改.
// 改成 build 时 ldflags 注入(-X main.version=xxx). fallback 为 "dev".
// build.sh 会在编译时读 module.prop 的 version 字段注入此变量.
var version = "dev"

// v5.9.9: build.sh 用 -X main.versionCode 从 module.prop 注入。
// 关于页据此显示真实 versionCode(此前前端把它硬编码在 data-vcode 属性)。
var versionCode = "0"

func readModulePropField(hncDir, key string) string {
	if hncDir == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(hncDir, "module.prop"),
		filepath.Join(moduleDir(hncDir), "module.prop"),
	}
	for _, p := range candidates {
		b, err := readStatusFile(p, 256<<10)
		if err != nil || len(b) == 0 {
			continue
		}
		if v := propLine(string(b), key); v != "" {
			return v
		}
	}
	return ""
}

// 编译时注入优先，开发态依次读取运行目录、模块目录和默认值。
func serverVersionField(dir, key, build, fallback string) string {
	if v := strings.TrimSpace(build); v != "" && v != fallback {
		return v
	}
	if v := readModulePropField(dir, key); v != "" {
		return v
	}
	return fallback
}

func ServerVersion(hncDir string) string {
	return serverVersionField(hncDir, "version", version, "dev")
}

func ServerVersionCode(hncDir string) string {
	return serverVersionField(hncDir, "versionCode", versionCode, "0")
}

func (s *server) serverVersion() string {
	if s == nil {
		return ServerVersion("")
	}
	return ServerVersion(s.hncDir)
}

func (s *server) serverVersionCode() string {
	if s == nil {
		return ServerVersionCode("")
	}
	return ServerVersionCode(s.hncDir)
}

func (s *server) readCachedJSONStringField(relPath, key string) string {
	if s == nil || s.hncDir == "" {
		return ""
	}
	raw, err := s.readCachedJSON(filepath.Join(s.hncDir, relPath))
	if err != nil {
		return ""
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	return strings.TrimSpace(asString(m[key]))
}

// dpidVersion 经 s.jsonCache 零子进程读取 run/dpi_state.json["version"], 回退 run/capabilities.json["dpid_version"]。
func (s *server) dpidVersion() string {
	if v := s.readCachedJSONStringField(filepath.Join("run", "dpi_state.json"), "version"); v != "" {
		return v
	}
	return s.readCachedJSONStringField(filepath.Join("run", "capabilities.json"), "dpid_version")
}

// watchdogVersion 经 s.jsonCache 零子进程读取 run/watchdog_actions.json["version"]。
func (s *server) watchdogVersion() string {
	return s.readCachedJSONStringField(filepath.Join("run", "watchdog_actions.json"), "version")
}

func main() {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case modemWorkerArg:
			os.Exit(radioControlWorker())
		case bandWorkerArg, radioCellWorkerArg:
			os.Exit(radioBandWorker(os.Args[1] == radioCellWorkerArg))
		}
	}
	flag.Parse()
	mode := selectedStartupMode()
	// Android 默认使用 UTC，先恢复统计、导出和维护操作共用的本地时区。
	time.Local = tzlocal.Location()
	dir := *flagHNCDir
	if *flagVersion {
		fmt.Println("hnc_httpd", ServerVersion(dir))
		return
	}
	if *flagDPIRules != "" {
		resp := actionDPIRulesUpdate(dir, map[string]string{"mode": *flagDPIRules})
		if !resp.OK {
			fmt.Fprintln(os.Stderr, resp.Error, resp.Detail)
			os.Exit(1)
		}
		fmt.Println(resp.Detail)
		return
	}

	listeners := readListenerOptions()
	if mode == modeServe {
		setupLog(dir)
		log.Printf("hnc_httpd %s starting, remote=%s(:%d, follows remote_enabled) loopback=%v(127.0.0.1:%d) tls=%v hnc_dir=%s",
			ServerVersion(dir), listeners.bind, listeners.port, listeners.localPort > 0, listeners.localPort, !listeners.noTLS, dir)
	} else {
		mode.checkRecoveryDir(dir)
	}

	fd := acquireHTTPDLock(dir, mode)
	if fd < 0 {
		return
	}
	defer syscall.Close(fd)
	mode.recover(dir)
	if mode == modeServe {
		listeners.serve(dir)
	}
}

type startupMode uint8

const (
	modeServe startupMode = iota
	modeRescue
	modeCleanupTun
	modeRecoverRadio
	modeRecoverBackup
	modeRollback
	modeDowngrade
)

// 互斥判断只做一次。降级准备仅接受本机控制器的固定调用，
// 即使后面重复传递的参数覆盖了原值，也不能改走另一条维护路径。
func selectedStartupMode() startupMode {
	rollback := *flagRollbackConfig
	downgrade := rollback == "prepare-620" || rollback == "cancel-620"
	for i, arg := range os.Args[1:] {
		opt := strings.TrimLeft(arg, "-")
		if opt == "rollback-config=prepare-620" || opt == "rollback-config=cancel-620" ||
			(arg == "prepare-620" || arg == "cancel-620") && strings.TrimLeft(os.Args[i], "-") == "rollback-config" {
			if !downgrade || len(os.Args) != 4 || os.Args[1] != "-hnc-dir" || os.Args[3] != "-rollback-config="+rollback {
				log.Print("invalid downgrade preparation arguments")
				os.Exit(65)
			}
		}
	}
	mode := modeServe
	selectMode := func(enabled bool, next startupMode) {
		if !enabled {
			return
		}
		if mode != modeServe || *flagDPIRules != "" || *flagVersion || flag.NArg() != 0 {
			log.Print("conflicting maintenance modes")
			os.Exit(65)
		}
		mode = next
	}
	selectMode(*flagRescueRun, modeRescue)
	selectMode(*flagCleanupTun0, modeCleanupTun)
	selectMode(*flagRecoverRadio, modeRecoverRadio)
	selectMode(*flagRecoverBackup, modeRecoverBackup)
	selectMode(rollback != "" && !downgrade, modeRollback)
	selectMode(downgrade, modeDowngrade)
	return mode
}

type listenerOptions struct {
	bind                      string
	port, httpPort, localPort int
	noTLS                     bool
}

func readListenerOptions() listenerOptions {
	opts := listenerOptions{bind: *flagBind, port: *flagPort, httpPort: *flagHTTPPort, localPort: *flagLoopbackPort, noTLS: *flagNoTLS}
	remote := opts.bind != "none"
	if opts.localPort < 0 || opts.localPort > 65535 ||
		remote && (opts.port < 1 || opts.port > 65535 || opts.httpPort < 0 || opts.httpPort > 65535) {
		fmt.Fprintln(os.Stderr, "error: invalid HTTP port")
		os.Exit(2)
	}
	if !remote && opts.localPort == 0 {
		fmt.Fprintln(os.Stderr, "error: -bind none needs -loopback-port > 0")
		os.Exit(2)
	}
	if remote && opts.bind != "auto" && opts.bind != "" {
		if err := validateBindAddress(opts.bind); err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid bind address:", err)
			os.Exit(2)
		}
	}
	return opts
}

func (mode startupMode) checkRecoveryDir(dir string) {
	if mode == modeRollback && *flagRollbackConfig != "snapshot" && *flagRollbackConfig != "restore" {
		log.Print("invalid rollback mode")
		os.Exit(65)
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		log.Fatal("recovery requires an absolute hnc-dir")
	}
	for _, path := range []string{dir, filepath.Join(dir, "data")} {
		if err := backupDirCheck(path, false); err != nil {
			log.Fatal(err)
		}
	}
}

// 常驻模式重复启动时直接退出，维护命令则向调用者报告锁冲突。
// 调用者持有 fd，直到本实例的 PID 记录和信号订阅都已回收。
func acquireHTTPDLock(dir string, mode startupMode) int {
	run := dir + "/run"
	if err := os.MkdirAll(run, 0700); err != nil {
		log.Fatal(err)
	}
	if err := backupDirCheck(run, false); err != nil {
		log.Fatal(err)
	}
	path := run + "/httpd.lock"
	const flags = syscall.O_CREAT | syscall.O_RDWR | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	fd, err := syscall.Open(path, flags, 0600)
	if (mode == modeServe || mode == modeRescue) && errors.Is(err, syscall.ENOSPC) {
		// 只回收已过期的无主临时文件。跨目录迁移须等到成功取得实例锁。
		if entries, e := os.ReadDir(run); e == nil {
			cutoff := time.Now().Add(-orphanTmpMinAge)
			for _, entry := range entries {
				if expiredTemporary(run, entry, cutoff) {
					_ = os.Remove(filepath.Join(dir, "run", entry.Name()))
				}
			}
		}
		fd, err = syscall.Open(path, flags, 0600)
	}
	if err != nil {
		log.Fatalf("open httpd instance lock %s: %v", path, err)
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Nlink != 1 {
		_ = syscall.Close(fd)
		log.Fatal("unsafe httpd instance lock")
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			log.Fatalf("take httpd instance lock %s: %v", path, err)
		}
		if mode != modeServe {
			log.Printf("cannot recover while another instance holds %s", path)
			os.Exit(75)
		}
		log.Printf("another hnc_httpd instance already holds %s", path)
		return -1
	}
	return fd
}

// 持锁后先处理不依赖配置的离线命令。常规启动、备份恢复和回滚
// 都必须先恢复中断的事务，确认旧文件一致后才能读取业务配置。
func (mode startupMode) recover(dir string) {
	switch mode {
	case modeRecoverRadio:
		if err := recoverRadioOffline(dir); err != nil {
			log.Print("蜂窝试用未确认恢复，请保留记录并核对手机设置")
			os.Exit(74)
		}
		fmt.Println("HNC_RADIO=verified")
		return
	case modeDowngrade:
		if err := prepareDowngrade620(dir); err != nil {
			if errors.Is(err, errStage620) {
				os.Exit(10)
			}
			log.Printf("降级准备未完成，请保留现场: %v", err)
			if errors.Is(err, errRulesLockTimeout) {
				os.Exit(75)
			}
			os.Exit(74)
		}
		return
	case modeRescue:
		if err := rescueOnce(dir); err != nil {
			log.Fatalf("runtime rescue incomplete: %v", err)
		}
		return
	case modeCleanupTun:
		if err := cleanupTun0(dir); err != nil {
			log.Fatalf("VPN 规则未能核验清理: %v", err)
		}
		fmt.Println("HNC_TUN0=verified")
		return
	}
	if err := recoverInterruptedBackup(dir); err != nil {
		if mode != modeServe && errors.Is(err, errRulesLockTimeout) {
			log.Printf("cannot recover while JSON lock is held: %v", err)
			os.Exit(75)
		}
		log.Fatalf("启动暂停，配置恢复失败，已保留事务现场: %v", err)
	}
	rulepackErr := recoverInterruptedRulepack(dir)
	if rulepackErr != nil {
		log.Printf("规则包恢复失败，保留事务现场: %v", rulepackErr)
	}
	// 回滚已有自己的已校验快照，不能在恢复前写入另一份历史规则。
	if *flagRollbackConfig != "restore" {
		if err := rulesStore.recoverMissingAtStartup(dir); err != nil {
			log.Printf("启动暂停，规则文件未能恢复: %v", err)
			if mode != modeServe && errors.Is(err, errRulesLockTimeout) {
				os.Exit(75)
			}
			os.Exit(74)
		}
	}
	if mode == modeServe && rulepackErr == nil {
		if err := publishCompiledFP(dir, time.Now(), fpAtStartup); err != nil {
			log.Printf("启动未能刷新采集器指纹，保留原件: %v", err)
		}
	}
	if mode == modeRollback {
		if err := rollbackConfig(dir, *flagRollbackConfig); err != nil {
			log.Printf("rollback configuration failed: %v", err)
			if errors.Is(err, errRulesLockTimeout) {
				os.Exit(75)
			}
			os.Exit(65)
		}
	}
}

// 这些资源只活到本轮服务退出，不放入跨请求共享的 server 状态。
type daemonRun struct {
	srv         *server
	stop        chan struct{}
	hub         *CoreHub
	local       *http.Server
	cancelLocal context.CancelFunc
}

func (opts listenerOptions) serve(dir string) {
	// 先注册信号，再启动任何可能拉起子进程的服务。持续接收重复信号直到清理完成。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	rescueRunTmpfs(dir)
	if err := repairAppLimitFlat(dir); err != nil {
		log.Printf("应用限速伴生文件或通知未恢复: %v", err)
		if e := markLimitRepair(dir); e != nil {
			log.Printf("无法登记应用限速待恢复状态: %v", e)
		}
	}
	if release, err := publishHTTPPID(dir + "/run/httpd.pid"); err == nil {
		defer release()
	} else {
		log.Printf("WARN: cannot write pid file: %v", err)
	}

	srv := newServer(dir)
	srv.consumeTokenRevokeRequests("startup")
	// 两个入口共用路由和鉴权链，远程监听仍按 remote_enabled 独立启停。
	handler := srv.handler()
	if opts.bind != "none" {
		srv.remote = newRemoteListener(dir, opts.bind, opts.port, opts.httpPort, opts.noTLS, handler)
	}
	localCtx, cancelLocal := context.WithCancel(context.Background())
	defer cancelLocal()
	run := daemonRun{srv: srv, cancelLocal: cancelLocal}
	if opts.localPort > 0 {
		run.local = &http.Server{
			Addr:              fmt.Sprintf("127.0.0.1:%d", opts.localPort),
			BaseContext:       func(net.Listener) context.Context { return localCtx },
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}
	run.start()
	sig := <-sigCh
	log.Printf("received signal %v, shutting down", sig)
	run.shutdown()
}

func (r *daemonRun) start() {
	srv := r.srv
	r.stop = make(chan struct{})
	loop := func(name string, fn func(<-chan struct{})) {
		srv.backgroundLoops.Run(name, r.stop, func() { fn(r.stop) })
	}
	// 需要排空的任务先登记再启动，其他任务收到停机通知后自行退出。
	tracked := func(name string, fn func(<-chan struct{})) {
		srv.shutdownWG.Go(func() { loop(name, fn) })
	}

	tracked("usb_auto", srv.usbAutoLoop)
	tracked("hotspot_perf", srv.hotspotPerfLoop)
	tracked("radio_trial", srv.radioTrialLoop)
	tracked("tokens", srv.tokens.SaveLoop)
	go loop("rate_limiter_gc", srv.limiter.GCLoop)
	go loop("prune", srv.pruneLoop)
	tracked("restore_finalize", srv.restoreFinalizeLoop)
	go loop("write_counter_gc", srv.writeCounter.GCLoop)
	go loop("offload", srv.OffloadLoop)
	tracked("app_usage", srv.AppUsageLoop)
	go loop("conntrack_destroy", srv.CtEventLoop)
	go loop("conntrack_new", srv.CtNewEventLoop)
	go loop("certificate_probe", srv.CertProbeLoop)
	tracked("limit_policy", srv.limitCtl.Loop)
	go loop("rate", srv.RateLoop)
	tracked("phone_usage", srv.PhoneUsageLoop)
	go loop("stats_calibration", srv.StatsCalibrationLoop)
	go loop("ipv6_neighbours", srv.V6NeighLoop)
	tracked("mac_merge", srv.MacMergeLoop)
	go loop("activity", srv.ActivityLoop)
	go loop("power_sampler", srv.PowerSamplerLoop)
	go loop("dns_takeover", srv.DNSTakeoverLoop)
	go loop("foreground_truth", srv.fgTruthLoop)
	go loop("self_resident", srv.SelfResidentLoop)
	tracked("autorate", srv.AutorateLoop)
	r.hub = srv.CoreHub()
	r.hub.Start(nil)
	srv.backgroundLoops.Guard("v6_start", func() { srv.StartV6FeatureLoops(r.stop) })
	go loop("blackbox", srv.StartBlackboxFlightLoop)
	if srv.remote != nil {
		if srv.remote.noTLS {
			log.Printf("WARN: TLS disabled (development only)")
		}
		tracked("remote_listener", srv.remote.Loop)
	}
	if r.local != nil {
		tracked("loopback_http", func(stop <-chan struct{}) { serveLoopback(stop, r.local, net.Listen) })
	}
}

func (r *daemonRun) shutdown() {
	deadline := time.Now().Add(5 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	srv := r.srv
	srv.beginShutdown()
	httpCommands.stop()
	r.cancelLocal()
	close(r.stop)
	// 同步撤掉 DNS 接管，防止进程先退出导致热点设备无法解析。
	srv.dnsTakeoverShutdown()
	if srv.remote != nil {
		srv.remote.stop("httpd 退出")
	}
	if r.local != nil {
		if err := r.local.Shutdown(ctx); err != nil {
			log.Printf("local HTTP shutdown: %v", err)
			_ = r.local.Close()
		}
	}
	if err := srv.signalCtl.Close(ctx); err != nil {
		log.Printf("signal monitor shutdown: %v", err)
	}
	// 只有未完成的蜂窝恢复记录可延长后台任务的期限，HTTP 不延长。
	workers := ctx
	if extra := srv.radioTrial.recoveryGrace(); extra > 0 {
		var done context.CancelFunc
		workers, done = context.WithDeadline(context.Background(), deadline.Add(extra))
		defer done()
	}
	if !srv.drainAndCloseCoreHub(workers, r.hub) {
		log.Printf("WARN: timed out waiting for helpers, persistence or feature loops on shutdown")
	}
	srv.flushCriticalStateOnShutdown(time.Now())
	log.Printf("shutdown complete")
}

// 周期任务均已在启动期登记。与按需任务的入场串行化，保证开始 Wait
// 后不会再从零新增任务；不能在此持 actionMu 或等待正在执行的对账。
func (srv *server) beginShutdown() {
	srv.rmacAsync.mu.Lock()
	srv.draining.Store(true)
	srv.rmacAsync.mu.Unlock()
	srv.radioAPI.survey.stop("")
}

// CoreHub.Close 会删除 v6Registry 中的循环和护航队列。保持它们可见，
// 直到所有生产者、在途写入退出，或共用停机期限到达。
func (srv *server) drainAndCloseCoreHub(ctx context.Context, hub *CoreHub) bool {
	drained := srv.waitShutdownWorkers(ctx)
	srv.closeCoreHub(hub)
	return drained
}

// 共用通知停机时创建的截止时间，不为各组任务重置超时。
func (srv *server) waitShutdownWorkers(ctx context.Context) bool {
	waitDone := make(chan struct{})
	go func() {
		httpCommands.wait()
		srv.shutdownWG.Wait()
		srv.waitV6FeatureLoops()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *server) flushCriticalStateOnShutdown(now time.Time) {
	if s == nil {
		return
	}
	s.limitCtl.flushUsage(now, false)
	if s.tokens != nil {
		if err := s.tokens.FlushIfDirty(); err != nil {
			log.Printf("WARN: shutdown tokens flush failed: %v", err)
		}
	}
	// 只补存当前安装目录已启动的引擎，避免关停时创建新单例或刷新另一份账本。
	if pu := activePhoneUsage(s.hncDir); pu != nil {
		pu.flush(now)
	}
	if err := s.finishAppUsage(now); err != nil {
		log.Printf("WARN: shutdown app usage flush failed: %v", err)
	}
}

// validateBindAddress 确保 bind 地址只可能是热点子网的 IP 或 0.0.0.0/loopback。
// 严格白名单:
//   - 必须是合法 IPv4
//   - 必须是 RFC 1918 私有地址段 (10/8 / 172.16-31/12 / 192.168/16)
//     或本地回环 127/8 (测试用)
//   - 允许 0.0.0.0 (rc3.1.6 起 · ColorOS tether 主机 IP 漂移问题, 仅当 PIN+cookie
//     鉴权开启时才安全; rc3.1.14 在 main 启动时会对 0.0.0.0+auth=false 联合配置
//     打 SECURITY WARN)
//   - 绝不允许任何公共 IP / ::
func validateBindAddress(addr string) error {
	ip := net.ParseIP(addr)
	if ip == nil {
		return fmt.Errorf("not a valid IP: %q", addr)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("only IPv4 supported (got %q)", addr)
	}
	// rc3.1.6: 允许 0.0.0.0 (监听所有接口).
	// 原因: ColorOS tether 给主机 .67 而网关是 .1, 单独绑 .67 则从 .1 访问 UNREACHABLE.
	// 已有 PIN + cookie 双层鉴权, 监听所有接口风险可控.
	if ip4.IsUnspecified() {
		return nil
	}
	// 私有地址段 OR loopback
	if ip4.IsPrivate() || ip4.IsLoopback() {
		return nil
	}
	return fmt.Errorf("bind address %q is not private (RFC 1918) or loopback; refusing to expose control plane to public network", addr)
}

func setupLog(hncDir string) {
	_ = os.MkdirAll(hncDir+"/logs", 0700)
	if err := backupDirCheck(hncDir+"/logs", false); err != nil {
		log.Printf("log directory unavailable: %v", err)
		return
	}
	f, err := openHTTPLog(hncDir + "/logs/httpd.log")
	if err != nil {
		// fallback 到 stderr
		log.Printf("WARN: cannot open log file: %v (logging to stderr)", err)
		return
	}
	log.SetOutput(f)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
}

// accessLogMiddleware 记录每个请求的基本信息
// 不记录请求 body(量大),不记录 cookie 明文(只记前 8 字符做识别)
func accessLogMiddleware(next http.Handler) http.Handler {
	return accessLogWithLogger(next, log.Default())
}

func accessLogWithLogger(next http.Handler, logger *log.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &loggingResponseWriter{ResponseWriter: w, status: 200}

		// 恢复 panic,不让一个请求崩整个 daemon
		defer func() {
			if p := recover(); p != nil {
				rw.status = 500
				logger.Printf("PANIC %s %s %s: %T", sanitizeField(r.RemoteAddr), sanitizeField(r.Method), sanitizeField(r.URL.Path), p)
				http.Error(rw, "internal error", http.StatusInternalServerError)
			}
			logger.Printf("%s %s %s %d %s",
				sanitizeField(ipOnly(r.RemoteAddr)), sanitizeField(r.Method), sanitizeField(r.URL.Path), rw.status, time.Since(start))
		}()
		next.ServeHTTP(rw, r)
	})
}

func ipOnly(addr string) string {
	// rc2 修 G11: 用 net.SplitHostPort 正确处理 IPv6
	//   IPv4:  "192.168.43.102:43210"     → "192.168.43.102"
	//   IPv6:  "[::1]:43210"               → "::1"      (原来 LastIndex(":") 切成 "[::1")
	//   裸 IP: 无端口的罕见 fallback       → 原样返回
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

type loggingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (lrw *loggingResponseWriter) WriteHeader(status int) {
	lrw.status = status
	lrw.ResponseWriter.WriteHeader(status)
}

// v5.11: 暴露被包装的底层 ResponseWriter。http.NewResponseController 靠
// Unwrap() 逐层找到真正的连接; 缺了它, /api/events 的 SetWriteDeadline/Flush
// 恒返回 ErrNotSupported → SSE 端点永远 500 "sse unsupported", 远程 SPA 一直
// 退回轮询 (api_events.go 注释"middleware 不包裹 w"与事实不符)。
func (lrw *loggingResponseWriter) Unwrap() http.ResponseWriter {
	return lrw.ResponseWriter
}
