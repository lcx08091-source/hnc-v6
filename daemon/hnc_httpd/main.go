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
	"hnc.io/dpid/tzlocal"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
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

	// rc11: when a remote listener is bound to 0.0.0.0 while rules.json still
	// says auth_required=false, force remote cookie auth in-process instead of
	// merely logging a warning. Loopback KSU requests without Origin/Referer keep
	// their local bypass in middleware.
	//
	// rc30.12.30 (P0.3): forceRemoteAuth 删除. rc30.12.18 默认拒绝重构后没人读它,
	// 启动时给它赋 true 的代码也一并删. 只保留 SECURITY log 提醒.
)

// 升级快照和开机早恢复前使用同一套单实例锁与事务恢复逻辑，不启动服务。
var flagRescueRun = flag.Bool("rescue-run", false, "verify and migrate legacy runtime snapshots, then exit")
var flagCleanupTun0 = flag.Bool("cleanup-tun0", false, "release verified VPN coexistence rules and exit")
var flagRecoverRadio = flag.Bool("recover-radio", false, "reconcile a pending local radio trial and exit")
var flagRecoverBackup = flag.Bool("recover-backup", false, "recover interrupted backup and exit")
var flagRollbackConfig = flag.String("rollback-config", "", "snapshot or restore upgrade configuration and exit")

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

// ServerVersion 全控制面版本号统一入口: 编译期 ldflags 注入优先, 开发态依次回退读
// <hncDir>/module.prop 与 moduleDir(hncDir)/module.prop。
func ServerVersion(hncDir string) string {
	if v := strings.TrimSpace(version); v != "" && v != "dev" {
		return v
	}
	if v := readModulePropField(hncDir, "version"); v != "" {
		return v
	}
	if v := strings.TrimSpace(version); v != "" {
		return v
	}
	return "dev"
}

// ServerVersionCode 全控制面整数版本号统一入口: 编译期 ldflags 注入优先, 开发态依次回退读
// <hncDir>/module.prop 与 moduleDir(hncDir)/module.prop。
func ServerVersionCode(hncDir string) string {
	if vc := strings.TrimSpace(versionCode); vc != "" && vc != "0" {
		return vc
	}
	if vc := readModulePropField(hncDir, "versionCode"); vc != "" {
		return vc
	}
	if vc := strings.TrimSpace(versionCode); vc != "" {
		return vc
	}
	return "0"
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
	if len(os.Args) == 2 && os.Args[1] == modemWorkerArg {
		os.Exit(radioControlWorker())
	}
	if len(os.Args) == 2 && (os.Args[1] == bandWorkerArg || os.Args[1] == radioCellWorkerArg) {
		os.Exit(radioBandWorker(os.Args[1] == radioCellWorkerArg))
	}
	flag.Parse()
	// 降级准备只接受本机控制器这一种调用。包括重复参数在内，
	// 不能让后出现的模式覆盖 prepare-620 再走另一条维护路径。
	prepare620 := *flagRollbackConfig == "prepare-620"
	for i, arg := range os.Args[1:] {
		if strings.TrimLeft(arg, "-") == "rollback-config=prepare-620" ||
			arg == "prepare-620" && strings.TrimLeft(os.Args[i], "-") == "rollback-config" {
			if !prepare620 || len(os.Args) != 4 || os.Args[1] != "-hnc-dir" || os.Args[3] != "-rollback-config=prepare-620" {
				log.Print("invalid downgrade preparation arguments")
				os.Exit(65)
			}
		}
	}
	// 所有离线维护入口互斥，参数错误不得绕过实例锁进入其他动作。
	maintenanceCount := 0
	for _, enabled := range []bool{*flagRescueRun, *flagCleanupTun0, *flagRecoverRadio, *flagRecoverBackup, *flagRollbackConfig != ""} {
		if enabled {
			maintenanceCount++
		}
	}
	maintenance := maintenanceCount > 0
	if maintenance && (maintenanceCount != 1 || *flagDPIRules != "" || *flagVersion || flag.NArg() != 0) {
		log.Print("conflicting maintenance modes")
		os.Exit(65)
	}
	// v5.12: GOOS=android 时 Go 标准库不读系统时区, time.Local 恒为 UTC ——
	// "今日"统计、本月流量、在线时长、导出时间窗的"本地零点"在东八区全都偏 8 小时。
	// 进程启动即换成真实本地时区(tzlocal 读 persist.sys.timezone / APEX tzdata)。
	time.Local = tzlocal.Location()

	if *flagVersion {
		fmt.Println("hnc_httpd", ServerVersion(*flagHNCDir))
		return
	}
	if *flagDPIRules != "" {
		resp := actionDPIRulesUpdate(*flagHNCDir, map[string]string{"mode": *flagDPIRules})
		if !resp.OK {
			fmt.Fprintln(os.Stderr, resp.Error, resp.Detail)
			os.Exit(1)
		}
		fmt.Println(resp.Detail)
		return
	}

	// v5.33: 远程端口只由 remote_enabled 决定(remote_listener.go), 启动参数只有一套。
	//   -bind auto(默认)/ <私网 IP>: remote_enabled=true 时开远程端口
	//   -bind none: 从不开远程端口
	haveRemote := *flagBind != "none"
	haveLocal := *flagLoopbackPort > 0
	if *flagLoopbackPort < 0 || *flagLoopbackPort > 65535 ||
		haveRemote && (*flagPort < 1 || *flagPort > 65535 || *flagHTTPPort < 0 || *flagHTTPPort > 65535) {
		fmt.Fprintln(os.Stderr, "error: invalid HTTP port")
		os.Exit(2)
	}
	if !haveRemote && !haveLocal {
		fmt.Fprintln(os.Stderr, "error: -bind none needs -loopback-port > 0")
		os.Exit(2)
	}
	if haveRemote && *flagBind != "auto" && *flagBind != "" {
		// 只允许私网 / loopback / 0.0.0.0, 绝不绑公网
		if err := validateBindAddress(*flagBind); err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid bind address:", err)
			os.Exit(2)
		}
	}

	if maintenance {
		if *flagRollbackConfig != "" && *flagRollbackConfig != "snapshot" && *flagRollbackConfig != "restore" && !prepare620 {
			log.Print("invalid rollback mode")
			os.Exit(65)
		}
		if !filepath.IsAbs(*flagHNCDir) || filepath.Clean(*flagHNCDir) != *flagHNCDir {
			log.Fatal("recovery requires an absolute hnc-dir")
		}
		for _, dir := range []string{*flagHNCDir, filepath.Join(*flagHNCDir, "data")} {
			if err := backupDirCheck(dir, false); err != nil {
				log.Fatal(err)
			}
		}
	} else {
		setupLog(*flagHNCDir)
		log.Printf("hnc_httpd %s starting, remote=%s(:%d, follows remote_enabled) loopback=%v(127.0.0.1:%d) tls=%v hnc_dir=%s",
			ServerVersion(*flagHNCDir), *flagBind, *flagPort, haveLocal, *flagLoopbackPort, !*flagNoTLS, *flagHNCDir)
	}

	// v5.40.2: 进程级非阻塞排他锁防双实例并发抢占 :8443 / 误删存活实例 httpd.pid
	if err := os.MkdirAll(*flagHNCDir+"/run", 0700); err != nil {
		log.Fatal(err)
	}
	if err := backupDirCheck(*flagHNCDir+"/run", false); err != nil {
		log.Fatal(err)
	}
	lockFile := *flagHNCDir + "/run/httpd.lock"
	lockFd, lockErr := syscall.Open(lockFile, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if (!maintenance || *flagRescueRun) && errors.Is(lockErr, syscall.ENOSPC) {
		// 只回收已过期的无主临时文件。跨目录迁移须等到成功取得实例锁。
		if entries, e := os.ReadDir(*flagHNCDir + "/run"); e == nil {
			cutoff := time.Now().Add(-orphanTmpMinAge)
			for _, entry := range entries {
				if expiredTemporary(*flagHNCDir+"/run", entry, cutoff) {
					_ = os.Remove(filepath.Join(*flagHNCDir, "run", entry.Name()))
				}
			}
		}
		lockFd, lockErr = syscall.Open(lockFile, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	}
	if lockErr != nil {
		log.Fatalf("open httpd instance lock %s: %v", lockFile, lockErr)
	}
	var lockStat syscall.Stat_t
	if err := syscall.Fstat(lockFd, &lockStat); err != nil || lockStat.Mode&syscall.S_IFMT != syscall.S_IFREG || lockStat.Nlink != 1 {
		_ = syscall.Close(lockFd)
		log.Fatal("unsafe httpd instance lock")
	}
	if err := syscall.Flock(lockFd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(lockFd)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			if maintenance {
				log.Printf("cannot recover while another instance holds %s", lockFile)
				os.Exit(75)
			}
			log.Printf("another hnc_httpd instance already holds %s", lockFile)
			return
		}
		log.Fatalf("take httpd instance lock %s: %v", lockFile, err)
	}
	defer syscall.Close(lockFd)
	// 停机已终止 HTTPD 时仍可接手未完成的试用。不开监听，不依赖规则文件可读。
	if *flagRecoverRadio {
		if err := recoverRadioOffline(*flagHNCDir); err != nil {
			log.Print("蜂窝试用未确认恢复，请保留记录并核对手机设置")
			os.Exit(74)
		}
		fmt.Println("HNC_RADIO=verified")
		return
	}
	if prepare620 {
		// 不能在核实前走常规启动恢复或迁移，尤其不能自动补写缺失规则。
		if err := prepareDowngrade620(*flagHNCDir); err != nil {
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
	}
	if *flagRescueRun {
		if err := rescueOnce(*flagHNCDir); err != nil {
			log.Fatalf("runtime rescue incomplete: %v", err)
		}
		return
	}
	// 卸载和停机仅依赖本次启动的归属台账，不读取或改写损坏的业务配置。
	if *flagCleanupTun0 {
		if err := cleanupTun0(*flagHNCDir); err != nil {
			log.Fatalf("VPN 规则未能核验清理: %v", err)
		}
		fmt.Println("HNC_TUN0=verified")
		return
	}
	// 持有单实例锁时优先恢复被中断的配置事务。在确认旧文件一致前不读取配置或启动后台写者。
	if err := recoverInterruptedBackup(*flagHNCDir); err != nil {
		if maintenance && errors.Is(err, errRulesLockTimeout) {
			log.Printf("cannot recover while JSON lock is held: %v", err)
			os.Exit(75)
		}
		log.Fatalf("启动暂停，配置恢复失败，已保留事务现场: %v", err)
	}
	// 回滚已有自己的已校验快照，不可在恢复它之前写入另一份历史规则。
	if *flagRollbackConfig != "restore" {
		if err := rulesStore.recoverMissingAtStartup(*flagHNCDir); err != nil {
			log.Printf("启动暂停，规则文件未能恢复: %v", err)
			if maintenance && errors.Is(err, errRulesLockTimeout) {
				os.Exit(75)
			}
			os.Exit(74)
		}
	}
	if *flagRollbackConfig != "" {
		if err := rollbackConfig(*flagHNCDir, *flagRollbackConfig); err != nil {
			log.Printf("rollback configuration failed: %v", err)
			if errors.Is(err, errRulesLockTimeout) {
				os.Exit(75)
			}
			os.Exit(65)
		}
		return
	}
	if *flagRecoverBackup {
		return
	}

	// 先注册，再启动任何会 fork 子进程的服务。直到退出前持续接收重复
	// SIGTERM，避免第二次信号绕过 DNS 撤销、持久化与等待子进程的过程。
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	// 启动急救: 在写入 run/httpd.pid 之前执行 EXDEV 安全的 run/ 抢救迁移与孤儿 .tmp 清理
	rescueRunTmpfs(*flagHNCDir)

	// 修复 JSON 已发布而伴生文件尚未同步时的异常退出。仅对有效源操作。
	if err := repairAppLimitFlat(*flagHNCDir); err != nil {
		log.Printf("应用限速伴生文件或通知未恢复: %v", err)
		if e := markLimitRepair(*flagHNCDir); e != nil {
			log.Printf("无法登记应用限速待恢复状态: %v", e)
		}
	}

	if release, err := publishHTTPPID(*flagHNCDir + "/run/httpd.pid"); err == nil {
		defer release()
	} else {
		log.Printf("WARN: cannot write pid file: %v", err)
	}

	srv := newServer(*flagHNCDir)

	// v5.9.0: httpd 停机期间 CLI 写入的撤销请求(run/token_revoke.request)
	// 在启动时补处理 —— httpd 不在时无人能用 token 鉴权,故不存在生效窗口。
	srv.consumeTokenRevokeRequests("startup")

	// 远程端口(:8443 + :8080 跳转): 按 remote_enabled 开关, 见 remote_listener.go。
	// rc3.1.14 的「0.0.0.0 + auth_required=false」SECURITY 提示随之搬到开端口时打。
	if haveRemote {
		srv.remote = newRemoteListener(*flagHNCDir, *flagBind, *flagPort, *flagHTTPPort, *flagNoTLS, srv.handler())
	}

	// 本机 KSU WebUI 由认证中间件校验管理员凭据，停机时同步终止长连接。
	loopbackCtx, stopLocal := context.WithCancel(context.Background())
	defer stopLocal()
	// 不走 TLS(loopback 不需要加密), 共享同一 handler
	// rc30.12.14: 补 Read/Write 超时. loopback 也是同一个 goroutine 模型.
	var loopbackSrv *http.Server
	if *flagLoopbackPort > 0 {
		loopbackSrv = &http.Server{
			Addr:              fmt.Sprintf("127.0.0.1:%d", *flagLoopbackPort),
			BaseContext:       func(net.Listener) context.Context { return loopbackCtx },
			Handler:           srv.handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}

	// Track the workers that must finish writing persistent state on shutdown.
	stopCh := make(chan struct{})
	startLoop := func(name string, run func(<-chan struct{}), tracked bool) {
		if tracked {
			srv.shutdownWG.Add(1)
		}
		go func() {
			if tracked {
				defer srv.shutdownWG.Done()
			}
			srv.backgroundLoops.Run(name, stopCh, func() { run(stopCh) })
		}()
	}

	startLoop("usb_auto", srv.usbAutoLoop, true)
	startLoop("hotspot_perf", srv.hotspotPerfLoop, true)
	startLoop("radio_trial", srv.radioTrialLoop, true)
	startLoop("tokens", srv.tokens.SaveLoop, true)
	startLoop("rate_limiter_gc", srv.limiter.GCLoop, false)
	startLoop("prune", srv.pruneLoop, false)
	startLoop("restore_finalize", srv.restoreFinalizeLoop, true)
	startLoop("write_counter_gc", srv.writeCounter.GCLoop, false)
	startLoop("offload", srv.OffloadLoop, false)
	startLoop("app_usage", srv.AppUsageLoop, true)
	startLoop("conntrack_destroy", srv.CtEventLoop, false)
	startLoop("conntrack_new", srv.CtNewEventLoop, false)
	startLoop("certificate_probe", srv.CertProbeLoop, false)
	startLoop("limit_policy", srv.limitCtl.Loop, false)
	startLoop("rate", srv.RateLoop, false)
	startLoop("phone_usage", srv.PhoneUsageLoop, true)
	startLoop("stats_calibration", srv.StatsCalibrationLoop, false)
	startLoop("ipv6_neighbours", srv.V6NeighLoop, false)
	startLoop("mac_merge", srv.MacMergeLoop, true)
	startLoop("activity", srv.ActivityLoop, false)
	startLoop("power_sampler", srv.PowerSamplerLoop, false)
	startLoop("dns_takeover", srv.DNSTakeoverLoop, false)
	startLoop("foreground_truth", srv.fgTruthLoop, false)
	startLoop("self_resident", srv.SelfResidentLoop, false)
	startLoop("autorate", srv.AutorateLoop, true)
	hub := srv.CoreHub()
	hub.Start(nil)
	srv.backgroundLoops.Guard("v6_start", func() { srv.StartV6FeatureLoops(stopCh) })
	startLoop("blackbox", srv.StartBlackboxFlightLoop, false)

	if srv.remote != nil {
		if *flagNoTLS {
			log.Printf("WARN: TLS disabled (development only)")
		}
		startLoop("remote_listener", srv.remote.Loop, true)
	}

	if loopbackSrv != nil {
		startLoop("loopback_http", func(stop <-chan struct{}) { serveLoopback(stop, loopbackSrv, net.Listen) }, true)
	}

	// 远程端口的监听失败由 remoteListener 自己重试(v5.33 前 8443 起不来会 log.Fatalf
	// 让整个进程退出, 本机 8444 也跟着没了), 这里只等信号。
	sig := <-sigCh
	log.Printf("received signal %v, shutting down", sig)
	shutdownAt := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), shutdownAt.Add(5*time.Second))
	defer cancel()
	srv.beginShutdown()
	httpCommands.stop()
	stopLocal()
	close(stopCh) // 通知所有 goroutine 停止(SaveLoop/PhoneUsageLoop/AppUsageLoop 做最后一次 Flush; remoteListener 关远程端口)
	// DPI v2: 同步撤掉 DNS 接管的 DNAT(不等 goroutine —— 进程马上退出, 规则留着会让热点设备解析失败)
	srv.dnsTakeoverShutdown()
	if srv.remote != nil {
		srv.remote.stop("httpd 退出")
	}
	if loopbackSrv != nil {
		if err := loopbackSrv.Shutdown(ctx); err != nil {
			log.Printf("local HTTP shutdown: %v", err)
			_ = loopbackSrv.Close()
		}
	}
	if err := srv.signalCtl.Close(ctx); err != nil {
		log.Printf("signal monitor shutdown: %v", err)
	}
	// HTTP draining always has its normal deadline. Only an outstanding
	// recovery journal can justify waiting for a slower modem on graceful TERM.
	workers := ctx
	if extra := srv.radioTrial.recoveryGrace(); extra > 0 {
		var done context.CancelFunc
		workers, done = context.WithDeadline(context.Background(), shutdownAt.Add(5*time.Second+extra))
		defer done()
	}
	if !srv.drainAndCloseCoreHub(workers, hub) {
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
	if s.tokens != nil {
		if err := s.tokens.FlushIfDirty(); err != nil {
			log.Printf("WARN: shutdown tokens flush failed: %v", err)
		}
	}
	if pu := s.phoneUsage(); pu != nil {
		pu.flush(now)
	}
	s.appUsageFlush(now)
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
