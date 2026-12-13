package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"hnc_httpd/internal/loops"
	"hnc_httpd/internal/webasset"

	"hnc.io/dpid/runfs"
)

// rateSample — RateLoop 私有的"上一帧"快照: 字节计数器变化时才前移, ts 记录
// 上次有变化的时刻 (不是上次采样时刻). 用来跨过 hotspotd 5s 刷新间隔而不掉零.
type rateSample struct {
	rxBytes int64
	txBytes int64
	ts      time.Time // 单调时钟, 上次字节有变化的时刻(防 NTP 回拨冻速率)
}

// rateOut — RateLoop 发布给读端的当前速率 (bytes/sec).
type rateOut struct {
	rxBps int64
	txBps int64
}

type server struct {
	// 64 位原子字段严格置于结构体起始偏移 0 处, 确保 32 位 GOARCH=arm 8 字节对齐安全
	blackboxCaptureUntilUnix atomic.Int64
	blackboxLastActiveMs     atomic.Int64
	blackboxShortCircuits    atomic.Int64
	blackboxRecordedTicks    atomic.Int64
	blackboxLoopMode         atomic.Int32
	draining                 atomic.Bool

	blackboxWakeOnce       sync.Once
	blackboxWakeCh         chan struct{}
	blackboxActivityHook   func() (<-chan struct{}, Activity)
	blackboxAutorateHook   func() (blackboxAutorateReading, bool)
	blackboxSampleOverride func(in BlackboxTickInput, ratesCopy map[string]rateOut) (BlackboxFrame, *BlackboxIncident)
	blackboxActiveDur      time.Duration
	blackboxPatrolDur      time.Duration
	blackboxHoldDur        time.Duration

	hncDir       string
	remote       *remoteListener // 远程端口(remote_listener.go); -bind none 时为 nil
	tokens       *TokensStore
	limiter      *RateLimiter
	writeCounter *WriteCounter // Patch 3.a per-token write rate limit
	// v5.9.0: serialize state-changing actions only. The underlying
	// shell scripts mutate tc/iptables/JSON in several steps, so /api/action
	// stays strictly serialized. Readers no longer take this lock: every JSON
	// file (devices/rules/device_names) is published by its writer via
	// tmp+rename, so a reader always sees a complete old or complete new
	// version; external writers (hotspotd/watchdog) never shared this lock
	// anyway, so the old RLock never provided real read consistency — it only
	// let one slow action (up to 60s: cleanup.sh) freeze every read endpoint.
	dpVerifyMu      sync.Mutex
	actionMu        sync.Mutex
	hubInit         sync.Mutex
	finalHub        atomic.Pointer[CoreHub]
	backgroundLoops loops.Supervisor
	staticAssets    webasset.Cache
	// 速率差分. 由单一后台 RateLoop 每 2s 更新, /api/devices 与 /api/live 都只读
	// s.rates → hero 与卡片永远同源一致. 取代旧的"每个请求各自差分并覆盖 lastSamples"
	// (两端点抢同一 map → dt 乱 → 速率发飘/掉零/hero 与卡片对不上).
	rateMu      sync.Mutex
	lastSamples map[string]rateSample // RateLoop 私有: 每台上一帧(字节变化时才前移)
	rates       map[string]rateOut    // RateLoop 发布: 每台当前 bps, 读端只读不改
	// rc3.1.26 · offload_status 缓存 (check_offload.sh 含 sleep 5, 避免每请求阻塞)
	// OffloadLoop 每 30s 跑一次脚本更新 offloadCache, apiOffloadStatus 直接读
	offloadMu    sync.RWMutex
	offloadCache offloadResp
	offloadReady bool // false 时返回 {active:false, detail:"PENDING"}, 避免首次启动 30s 窗口内假报 IDLE
	// v5.9.1 P1: token_revoke.request 消费串行化。middleware 每请求都调,
	// 多 goroutine 并发时 apply() 的 os.Remove(.working) 会删掉另一个
	// goroutine 刚 Rename 出来、尚未 ReadFile 的 .working → 该批撤销永久
	// 丢失(marker 已被 rename 走, 60s poll 也补不回)。快路径不取锁。
	revokeMu sync.Mutex
	// v6 review fix: data/run 下 JSON 的 mtime+size 缓存, 服务 /api/live 等
	// 高频轮询端点 (见 jsoncache.go)。命中时零读盘零解析。
	jsonCache *jsonFileCache
	// 设备配额 + 分时段限速控制器(limit_policy.go)
	limitCtl *limitCtl
	// v5.37.0: 上游 5G 信号波动自适应总带宽控制器(autorate.go)
	autorate *autorateCtl
	// v5.38.0: 零唤醒热点本机 5G/Wi-Fi 实时信号质量监测器(signal_monitor.go)
	signalCtl *signalMonitor
}

func newServer(hncDir string) *server {
	s := &server{
		hncDir:         hncDir,
		tokens:         NewTokensStore(filepath.Join(hncDir, "data", "remote_tokens.json")),
		limiter:        NewRateLimiter(),
		writeCounter:   NewWriteCounter(),
		jsonCache:      newJSONFileCache(),
		blackboxWakeCh: make(chan struct{}, 1),
		lastSamples:    make(map[string]rateSample),
		rates:          make(map[string]rateOut),
	}
	s.limitCtl = newLimitCtl(hncDir, &s.actionMu)
	s.autorate = newAutorateCtl(hncDir)
	s.signalCtl = newSignalMonitor(hncDir)
	ipOwnerConfigure(hncDir) // DPI v2: 离线 IP 归属库路径(ip_owner.go, 首次查询时懒加载)
	v6ProvidersOnce.Do(registerDefaultV6VectorProviders)
	return s
}

// checkWriteRate 限每 TokenID 60 写/分钟
// 返回 true 允许, false 拒绝
func (s *server) checkWriteRate(key string) bool {
	return s.writeCounter.CheckAndIncr(key)
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()

	// 静态页(/ = dashboard,走 authMiddleware 保护)
	mux.HandleFunc("/", s.serveIndex)

	// v4.0 Patch 2.b: 配对页 + 配对 endpoint
	// 外层 unauthRateLimit 每 IP 20 req/s; PIN 5 次/分钟 锁在 handlePairVerify 内部
	mux.Handle("/pair", s.unauthRateLimitMiddleware(http.HandlerFunc(s.handlePair)))
	mux.Handle("/api/pair/verify", s.unauthRateLimitMiddleware(http.HandlerFunc(s.handlePairVerify)))

	// 只读 API(被 authMiddleware 保护,2.b 默认 remote_auth_required=false 放行)
	mux.HandleFunc("/api/health", s.apiHealth)
	mux.HandleFunc("/api/rollback_ack", s.requireMutation(s.apiRollbackAck)) // v5.29 T3: 横幅「知道了」
	// v5.9.92: 鉴权身份查询 —— apiHealth 的 rc30.12.30 注释自己给的方案
	// ("如果未来想恢复 session label, 走独立 /api/whoami 端点 (鉴权)")。
	// 远程 SPA 的登出按钮因 session_label 删除而恒隐藏, doLogout 白写。
	mux.HandleFunc("/api/whoami", s.apiWhoami)
	mux.HandleFunc("/api/devices", s.apiDevices)
	mux.HandleFunc("/api/live", s.apiLive)
	mux.HandleFunc("/api/capabilities", s.apiCapabilities)
	mux.HandleFunc("/api/metrics", s.apiMetrics)
	mux.HandleFunc("/api/sla", s.apiSLA)       // rc42: 只读运行健康聚合
	mux.HandleFunc("/api/events", s.apiEvents) // rc44: SSE 推送(仅远程 SPA)
	mux.HandleFunc("/api/stats", s.apiStats)
	mux.HandleFunc("/api/templates", s.apiTemplates)
	mux.HandleFunc("/api/autorate", s.apiAutorate)
	mux.HandleFunc("/api/signal", s.apiSignal)
	mux.HandleFunc("/api/apps_overview", s.apiAppsOverview)
	mux.HandleFunc("/api/rules_hub", s.apiRulesHub)
	mux.HandleFunc("/api/dpi_cockpit", s.apiDPICockpit)
	// v5.3.0-rc12: DPI passive observability (hnc_dpid daemon)
	mux.HandleFunc("/api/dpi_state", s.apiDPIState)
	mux.HandleFunc("/api/dpi_probe", s.apiDPIProbe)
	mux.HandleFunc("/api/dpi_eval", s.apiDPIEval) // v5.24 T4: 本机识别自评(只读)
	// rc30.4: traffic history (per-app pie + per-hour line chart)
	mux.HandleFunc("/api/dpi_history", s.apiDPIHistory)
	// rc30.5: alert log (unknown device detection)
	mux.HandleFunc("/api/alert_config", s.apiAlertConfig)
	mux.HandleFunc("/api/online_hours", s.apiOnlineHours)
	mux.HandleFunc("/api/alerts", s.apiAlerts)
	// rc30.6: per-app rate limit config
	mux.HandleFunc("/api/app_limits", s.apiAppLimits)
	// logout: 需要已鉴权才能 revoke 自己(无鉴权也能清 cookie)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// v5.0 新增 GET endpoint (B 路线 · 修 Bug 2/A/C)
	mux.HandleFunc("/api/config", s.apiConfig)
	mux.HandleFunc("/api/tokens", s.apiTokens)
	mux.HandleFunc("/api/iface_info", s.apiIfaceInfo)
	mux.HandleFunc("/api/logs", s.apiLogs)
	mux.HandleFunc("/api/offload_status", s.apiOffloadStatus) // v5.1 P2-6
	// v5.11: 新 WebUI 前后端对齐(取代旧前端直接 shell)
	mux.HandleFunc("/api/rules_export", s.apiRulesExport)
	mux.HandleFunc("/api/run_status", s.apiRunStatus)
	mux.HandleFunc("/api/proc_health", s.apiProcHealth)
	mux.HandleFunc("/api/selfcheck", s.apiSelfcheck)              // v5.20: 自检报告(selfcheck.go / selfcheck_api.go)
	mux.HandleFunc("/api/dataplane_verify", s.apiDataplaneVerify) // v5.40.0 T2.9: 数据面命中自检接口
	mux.HandleFunc("/api/dpi_rules", s.apiDPIRules)
	mux.HandleFunc("/api/usage_month", s.apiUsageMonth)   // v5.12: 设备本月流量
	mux.HandleFunc("/api/connections", s.apiConnections)  // v5.13: 实时连接(conntrack)
	mux.HandleFunc("/api/discover", s.apiDiscover)        // v5.15: 未知应用发现
	mux.HandleFunc("/api/app_usage", s.apiAppUsage)       // v5.16: 按应用的真实流量(conntrack)
	mux.HandleFunc("/api/app_time", s.apiAppTime)         // v6.x: 应用使用时长 + 时长上限/类别封锁(app_time.go)
	mux.HandleFunc("/api/dpi_unknown", s.apiDPIUnknown)   // v6.x: 未识别流量 Top(教规则用)
	mux.HandleFunc("/api/dpi_fp", s.apiDPIFP)             // v6.x DPI v2: 学到的指纹 + 用户纠正(fp_learn.go)
	mux.HandleFunc("/api/fg_timeline", s.apiFgTimeline)   // DPI v2: 前台应用时间线 + 前台分钟数(fg_model.go)
	mux.HandleFunc("/api/dpi_startup", s.apiDPIStartup)   // v5.27 T3: 启动指纹(影子运行, startup_fp.go)
	mux.HandleFunc("/api/fg_compare", s.apiFgCompare)     // v5.27 T4: 经典 / HMM 前台对比统计(fg_hmm.go)
	mux.HandleFunc("/api/dpi_rulepack", s.apiDPIRulepack) // v5.27 T6: 我的规则包 摘要 / 导入(rulepack.go)
	// v5.21: 加密 DNS 策略 + 拦截计数(encdns.go)
	mux.HandleFunc("/api/encdns", s.apiEncdns)
	// DPI v2: 可选「HNC DNS 接管」状态 / 逐设备查询日志(dns_takeover.go)
	mux.HandleFunc("/api/dns", s.apiDNS)
	mux.HandleFunc("/api/dns/log", s.apiDNSLog)
	mux.HandleFunc("/api/phone_usage", s.apiPhoneUsage)   // 本机与热点月度流量(按网络/按卡)
	mux.HandleFunc("/api/stats_health", s.apiStatsHealth) // v5.21: 统计健康(精确模式/iptables/时钟/分流漏计)
	mux.HandleFunc("/api/sim", s.apiSim)                  // 模拟环境状态(sim.go)
	mux.HandleFunc("/api/mac_merge", s.apiMacMerge)       // v5.21: 随机 MAC 疑似同一设备建议 + 别名表(mac_merge.go)
	mux.HandleFunc("/api/power", s.apiPower)              // v5.22: 功耗自测 + 活动状态 + 各循环当前间隔(power_stats.go)
	mux.HandleFunc("/api/module_update", s.apiModuleUpdate)
	mux.HandleFunc("/changelog.html", s.serveWebrootPage("changelog.html"))
	mux.HandleFunc("/index.html", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/json-health.html", s.serveWebrootPage("json-health.html"))
	mux.HandleFunc("/api/json_health", s.apiJSONHealth)
	mux.HandleFunc("/api/health_check", s.apiQuickHealthCheck)
	// v5.11: 新 WebUI 的底栏折射库(Hyalite, MIT)
	mux.HandleFunc("/hyalite.js", s.serveWebrootPage("hyalite.js"))
	// v5.22: WebUI 拆分后的样式/脚本(webroot/css/*.css、webroot/js/*.js), 逐个字面量注册
	for _, a := range webuiAssets {
		mux.HandleFunc("/"+a, s.serveWebrootPage(a))
	}

	// v4.0 Patch 3.a: 写操作统一 endpoint, 内部白名单 + per-token rate limit + CSRF
	// 必经 authMiddleware(不允许过渡期匿名写)
	mux.HandleFunc("/api/action", s.handleAction)

	// v5.5: self-capture (own phone's traffic attribution by uid → pkg)
	mux.HandleFunc("/api/self", s.apiSelf)
	mux.HandleFunc("/api/self/studio", s.apiSelfStudio) // v5.35.0: 本机真值自训练工作台全景状态
	// v5.8.2 (audit P2-2): state-changing endpoints go through requireMutation
	// (POST + application/json + X-HNC-CSRF + body cap), same guard /api/action
	// uses. These previously decoded raw bodies with no CSRF/content-type/size
	// check.
	mux.HandleFunc("/api/self/toggle", s.requireMutation(s.apiSelfToggle))
	// v5.6.0-rc6: independent toggle for auto-expand. Separate from
	// self_capture because auto-expand mutates rule files (different
	// risk profile from read-only observation).
	mux.HandleFunc("/api/self/auto_expand/toggle", s.requireMutation(s.apiAutoExpandToggle))
	// v5.7.0-rc2: gate for brand-new-apex auto-promotion (走法2 candidate flywheel)
	mux.HandleFunc("/api/self/auto_promote/toggle", s.requireMutation(s.apiAutoPromoteToggle))
	mux.HandleFunc("/api/self/ifaces", s.apiSelfIfaces)
	mux.HandleFunc("/api/self/attrib", s.apiSelfAttrib)
	mux.HandleFunc("/api/export", s.requireMutation(s.apiExport))
	mux.HandleFunc("/api/exports", s.apiExportList)
	mux.HandleFunc("/api/exports/", s.apiExportFile)

	// v6.1: 本机守护核心只读引擎(eBPF 实时网速 + 前后台耗流、后台耗电/唤醒排行、L1 零抓包隐私安检)
	mux.HandleFunc("/api/local_apps/traffic", s.apiLocalAppsTraffic)
	mux.HandleFunc("/api/local_apps/power", s.apiLocalAppsPower)
	mux.HandleFunc("/api/local_apps/privacy_audit", s.apiLocalAppsPrivacyAudit)
	mux.HandleFunc("/api/v6/local_apps/traffic", s.apiLocalAppsTraffic)
	mux.HandleFunc("/api/v6/local_apps/power", s.apiLocalAppsPower)
	mux.HandleFunc("/api/v6/local_apps/privacy_audit", s.apiLocalAppsPrivacyAudit)

	// v6.0.0 · Vector: 挂载四舱壁无锁快照聚合、五大王牌战术舱与截图全量特性包路由
	s.RegisterCoreHubRoutes(mux)
	s.registerV6FeatureRoutes(mux)
	s.registerV6ScreenshotPackRoutes(mux)

	// 中间件链: securityHeaders → accessLog → authMiddleware → mux
	// securityHeaders 在最外层, auth 失败的 401 响应也带头。
	// v5.22: webuiAccessGuard(白名单纵深防御, 防火墙之后的第二层)在鉴权之前,
	// 被拒客户端连配对页都拿不到。
	return securityHeaders(accessLogMiddleware(s.webuiAccessGuard(s.authMiddleware(activityTouchMiddleware(mux)))))
}

// ═══ 静态资源 ═══════════════════════════════════════════════════

const defaultWebrootDiskDir = "/data/adb/modules/hotspot_network_control/webroot/"

func (s *server) resolveWebrootPath(name string) string {
	if s != nil && s.hncDir != "" {
		cand := filepath.Join(s.hncDir, "webroot", name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Size() > 0 {
			return cand
		}
		if webrootDiskDir == defaultWebrootDiskDir {
			modCand := filepath.Join(moduleDir(s.hncDir), "webroot", name)
			if st, err := os.Stat(modCand); err == nil && !st.IsDir() && st.Size() > 0 {
				return modCand
			}
		}
	}
	if webrootDiskDir == defaultWebrootDiskDir {
		modCand := filepath.Join(primaryModuleDir, "webroot", name)
		if st, err := os.Stat(modCand); err == nil && !st.IsDir() && st.Size() > 0 {
			return modCand
		}
	}
	return webrootDiskDir + name
}

func (s *server) serveIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	index, err := s.readWebAsset("index.html")
	if err == nil {
		index = s.staticAssets.Index(index, webuiVersionedAssets, []string{"hyalite.js", "js/vector_v6.js"}, s.readWebAsset)
		index.Serve(w, r, "index.html", "text/html; charset=utf-8", "private, no-cache")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte("<!doctype html><meta charset=utf-8><p>HNC WebUI 文件缺失(webroot/index.html),安装不完整,请重新刷入模块。</p>"))
}

func (s *server) readWebAsset(name string) (*webasset.Asset, error) {
	return s.staticAssets.Read(s.resolveWebrootPath(name))
}

func (s *server) serveWebrootPage(name string) http.HandlerFunc {
	contentType := "text/html; charset=utf-8"
	switch {
	case strings.HasSuffix(name, ".js"):
		contentType = "application/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		contentType = "text/css; charset=utf-8"
	}
	return func(w http.ResponseWriter, r *http.Request) {
		asset, err := s.readWebAsset(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		cacheControl := "no-cache"
		if contentType != "text/html; charset=utf-8" && r.URL.Query().Get("v") == asset.Revision() {
			cacheControl = "public, max-age=31536000, immutable"
		}
		asset.Serve(w, r, name, contentType, cacheControl)
	}
}

// webrootDiskDir 模块 webroot 的磁盘位置(测试里替换成临时目录)。
var webrootDiskDir = "/data/adb/modules/hotspot_network_control/webroot/"

// webuiAssets v5.22: webroot/index.html 引用的样式与脚本(相对 webroot)。
// 与 index.html 的 <link>/<script src> 保持一致(test/unit/test_webui_v6.sh 校验);
// isPublicPath 按 /css/、/js/ 前缀放行 —— 纯静态代码, 不含任何数据。
var webuiAssets = []string{
	"css/base.css", "css/apple.css", "css/liquid.css",
	"js/core.js", "js/fx.js", "js/devices.js", "js/apps.js",
	"js/stats.js", "js/settings.js", "js/sheets.js", "js/vector_v6.js", "js/main.js",
}

var webuiVersionedAssets = append([]string{"hyalite.js"}, webuiAssets...)

var v6ProvidersOnce sync.Once

func registerDefaultV6VectorProviders() {
	RegisterServerVectorSyncProvider("v6", func(srv *server) any {
		if srv == nil {
			return nil
		}
		return srv.v6FeaturesSummary()
	})
	RegisterServerVectorSyncProvider("v6_pack", func(srv *server) any {
		if srv == nil {
			return nil
		}
		return srv.v6ScreenshotPackSummary()
	})
}

// v6RequiredAPIMarkers 确保 Go 1.27 arm64 编译器不会把等值比较路由字面量折叠为移位立即数,
// 保证 build.sh 与 artifact_sanity_check.sh 原始字节扫描恒定命中。
var v6RequiredAPIMarkers = []string{
	"/api/dpi_state",
	"/api/dpi_probe",
	"dpi_rebind",
	"/api/dataplane_verify",
	"dataplane_verify_run",
	"/api/health_check",
	"json_doctor_repair",
	"/api/vector_sync",
	"/api/v6/diag_dump",
	"/api/leakguard/events",
	"/api/v6/express",
	"/api/v6/update_leash",
	"/api/v6/scalpel/flows",
	"/api/v6/thermo",
	"/api/v6/blackbox",
	"/api/v6/multi_iface",
	"/api/v6/native_subtrees",
	"/api/backup",
	"/api/local_apps/traffic",
	"/api/local_apps/power",
	"/api/local_apps/privacy_audit",
	"/api/local_apps/firewall",
}

// ═══ API: health check ═════════════════════════════════════════

// apiWhoami 返回当前鉴权 token 的身份信息(v5.9.92)。
// /api/health 在 isPublicPath → middleware 不注入 token, 那里的 session_label
// 是死代码(rc30.12.30 P0.4 删除); 本端点【不在】isPublicPath, 走完整 cookie
// 鉴权后才能到达, 因此能安全地返回 label —— 远程 SPA 的登出按钮据此复活。
func (s *server) apiWhoami(w http.ResponseWriter, r *http.Request) {
	// v5.22: authMiddleware 存的是 Token 值(不是 *Token), 旧断言恒失败 → 恒 401。
	var tok *Token
	switch v := r.Context().Value(ctxKeyToken).(type) {
	case Token:
		tok = &v
	case *Token:
		tok = v
	}
	if tok == nil {
		// 理论不可达(非公开路径 + 鉴权中间件在前), 防御性 401
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "not authenticated"})
		return
	}
	tid, _ := r.Context().Value(ctxKeyTokenID).(string)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":            true,
		"authenticated": true,
		"token_id":      TokenIDLogPrefix(tid), // 日志前缀形态(前 8 字符), 不回完整 ID
		"session_label": tok.Label,
		"label":         tok.Label,
		"ip_hint":       tok.IPHint,
		"created":       tok.Created,
		"last_seen":     tok.LastSeen,
	})
}

func (s *server) apiHealth(w http.ResponseWriter, r *http.Request) {
	// v4.0.0-patch1.3: 暴露 watchdog passive mode 状态
	// watchdog 在 check_health 反复失败时进入 passive,touch 这个 marker 文件
	// 远端 dashboard 读到 watchdog_passive=true 时显示 warning 让用户知情
	passive := false
	if _, err := os.Stat(filepath.Join(s.hncDir, "run", "watchdog_passive.marker")); err == nil {
		passive = true
	}

	// rc30.12.30 (P0.4): 删 session_label 死代码.
	// 之前从 ctx 取 Token 拿 Label 写进 resp, 但 /api/health 在 isPublicPath,
	// authMiddleware 不会 inject ctxKeyToken, tokVal 永远 nil. 这段代码从来没跑过.
	// 选项:
	//   (a) 移出 isPublicPath - 但远程 WebUI 顶部 fetch('/api/health') 探活会拿
	//       version 和 watchdog_passive (app.js:974), 移走会破坏匿名探活. 不可接受.
	//   (b) 删 session_label 死代码 - 保留匿名探活, 失去 session label UX (次要功能).
	// 选了 (b). 如果未来想恢复 session label, 走独立 /api/whoami 端点 (鉴权).
	//
	// rc30.12.33 (P1.3b): 删 hnc_dir 字段. /api/health 在 isPublicPath,
	// 任何能访问端口的网络方都能拿到. hnc_dir 是模块部署路径
	// (典型 /data/local/hnc), 暴露给匿名调用属于信息泄露 — 帮助攻击者
	// 定位文件系统结构. grep webroot 确认前端无任何代码读 health.hnc_dir,
	// 删除零回归. 如果未来某管理面需要 hnc_dir, 走鉴权端点 (/api/whoami 之类).
	runtime.KeepAlive(&v6RequiredAPIMarkers)
	runtime.KeepAlive(&dataplaneRequiredAPIMarkers)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":             "ok",
		"version":            s.serverVersion(),
		"version_code":       s.serverVersionCode(),
		"watchdog_passive":   passive,
		"loop_panics":        s.backgroundLoops.Snapshot(),
		"run_write_rejected": runfs.Rejected(),
		// v5.29 T3: 升级回滚信息(前端顶部横幅; 值域见 rollback.go)
		"rollback": s.rollbackStatus(),
		// v5.29 T4: 流量录制状态(录制结束文件消失, 前端停止轮询)
		"capture_rec": captureRecordStatus(s.hncDir),
		"v6_routes":   len(v6RequiredAPIMarkers),
	})
}

// ═══ API: devices ═══════════════════════════════════════════════
// 读取 devices.json 和 rules.json,合并成 dashboard 用的结构
// 跟 WebUI 的 readAndRender 做同样的事,但在后端合并,前端只渲染

func (s *server) apiDevices(w http.ResponseWriter, r *http.Request) {
	status, payload := s.buildDevicesPayload()
	writeJSON(w, status, payload)
}

// 缓存读成功仅证明 JSON 语法正确。设备、规则和简版汇总必须用同一份结构校验。
// 空对象代表有效的空快照，损坏或不完整的数据不能让前端覆盖最后一份可用状态。
func deviceSnapshotAvailable(rows map[string]any) bool {
	if rows == nil {
		return false
	}
	for _, v := range rows {
		if row, ok := v.(map[string]any); !ok || row == nil {
			return false
		}
	}
	return true
}
func ruleSnapshotAvailable(root map[string]any) bool {
	if root == nil {
		return false
	}
	if raw, ok := root["devices"]; ok {
		rows, _ := raw.(map[string]any)
		if !deviceSnapshotAvailable(rows) {
			return false
		}
	}
	if raw, ok := root["blacklist"]; ok {
		if _, list := raw.([]any); !list {
			return false
		}
	}
	return true
}

// 在线与离线设备共享目标字段。方向由匹配当前代次和目标的执行收据决定，
// 不再复制上次启动留下的成功标志，也不在高频读取路径执行任何外部命令。
func mergeDeviceRule(hncDir, mac string, row, rule map[string]any, inactive bool) {
	for _, k := range []string{"mark_id", "down_mbps", "up_mbps", "delay_ms", "jitter_ms", "loss_pct", "limit_enabled", "sqm_enabled", "whitelist", "app_qos", "apply_error"} {
		delete(row, k)
		if v, ok := rule[k]; ok {
			row[k] = v
		}
	}
	row["limit_pending_sync"] = anyToRuleBool(rule["limit_pending_sync"])
	delete(row, "limit_target_up_mbps")
	delete(row, "limit_apply_mode")
	if anyToRuleBool(rule["limit_enabled"]) && numFieldGT0(rule["limit_target_up_mbps"]) {
		row["limit_target_up_mbps"] = rule["limit_target_up_mbps"]
		row["limit_apply_mode"] = "down_only"
	}
	target, err := savedDelayTarget(rule)
	row["delay_enabled"] = target.active()
	mode, pending := "none", err != nil || target.active() || anyToRuleBool(rule["delay_pending_sync"])
	if !inactive && (pending || rule["delay_enabled"] != nil) {
		mode, pending = delayDeviceStatus(hncDir, mac, rule)
	}
	row["delay_apply_mode"], row["delay_pending_sync"] = mode, pending
}

func (s *server) buildDevicesPayload() (int, map[string]interface{}) {
	// v5.9.0: lock-free read path (was hotfix5's stateMu.RLock). Each JSON
	// below is atomically published by its writer (tmp+rename), so this
	// snapshot is per-file consistent without any lock; cross-file skew was
	// always possible (hotspotd/watchdog write without httpd's lock) and is
	// tolerated by the UI. Action writes stay serialized via s.actionMu, and
	// a slow remote reader no longer queues behind a 30-60s shell action.
	devicesPath := filepath.Join(s.hncDir, "data", "devices.json")
	rulesPath := filepath.Join(s.hncDir, "data", "rules.json")
	namesPath := filepath.Join(s.hncDir, "data", "device_names.json")

	devicesRaw, err := s.jsonCache.read(devicesPath)
	if err != nil {
		// hotfix5: devices.json can be temporarily missing while hotspotd starts or
		// when the hotspot is off. Still return persistent rules/blacklist entries
		// so the remote and on-device UI can show and clear configured state.
		log.Printf("apiDevices: read devices.json failed, using empty device snapshot: %v", err)
		devicesRaw = map[string]interface{}{}
	}
	devicesMap, _ := devicesRaw.(map[string]interface{})
	devicesReady := err == nil && deviceSnapshotAvailable(devicesMap)
	if devicesMap == nil {
		log.Printf("apiDevices: devices.json root is not an object, using empty device snapshot")
		devicesMap = map[string]interface{}{}
	}

	rulesRaw, rulesErr := s.jsonCache.read(rulesPath)
	rulesMap, _ := rulesRaw.(map[string]interface{})
	rulesReady := rulesErr == nil && ruleSnapshotAvailable(rulesMap)
	if rulesMap == nil {
		rulesMap = map[string]interface{}{}
	}

	namesRaw, _ := s.jsonCache.read(namesPath)
	namesMap, _ := namesRaw.(map[string]interface{})
	if namesMap == nil {
		namesMap = map[string]interface{}{}
	}

	// v5.7.0-rc5 (阶段5): per-client app identification. dpid already classifies
	// client SNIs into apps and writes them under dpi_state.json "clients" keyed
	// by client-key, each with client_mac + top_apps. Join them onto devices by
	// MAC so the 设备 tab can show "what app is this device using".
	dpiApps := s.dpiAppsByMAC()
	// v5.13: dpid 被动设备识别(DHCP/mDNS/域名指纹) → 设备卡的系统/品牌/类型
	dpiIdent := s.dpiIdentByMAC()
	// v5.14: 「正在用」—— conntrack 实时速率按应用平滑后的结果
	liveApps := s.liveAppsByMAC()
	liveCalls := liveCallsByMAC() // v5.16: 通话检测(连接表)
	// v5.21: 客户端 VPN/代理检测(traffic_ident.go)
	vpnVerdicts := identVPNVerdicts()
	// DPI v2: 流形态分类「此刻在: 看视频/通话/游戏/下载/浏览」(flow_shape.go)
	trafficTypes := trafficTypesByMAC()
	fgViews := fgViewsByMAC(time.Now()) // DPI v2: 前台应用模型(fg_model.go)

	deviceRules, _ := rulesMap["devices"].(map[string]interface{})
	blacklist, _ := rulesMap["blacklist"].([]interface{})
	blSet := make(map[string]bool)
	for _, m := range blacklist {
		if s, ok := m.(string); ok {
			blSet[strings.ToLower(s)] = true
		}
	}

	now := time.Now()
	nowUnix := now.Unix()
	explicitInactive := hotspotExplicitlyInactive(s.hncDir) && !s.simActive()
	simOn := s.simOn()

	// 速率: 读后台 RateLoop 发布的快照 (只读, 不在请求里计算). 拷一份避免持锁遍历.
	s.rateMu.Lock()
	ratesSnap := make(map[string]rateOut, len(s.rates))
	for k, v := range s.rates {
		ratesSnap[k] = v
	}
	s.rateMu.Unlock()

	// 只读叠加 SHM 活跃槽位(与 CoreHub /api/vector_sync 完全同源, 绝不写 data/devices.json 严守 m4_owner 唯一写者铁律),
	// 再以 2s 冷却只读合并内核邻居表兜底。
	var shmOnline map[string]bool
	if !explicitInactive {
		shmRes := s.readDpiShmSnapshotReadonly(now)
		devicesMap, shmOnline = s.mergeLiveObservationsReadonly(devicesMap, shmRes, now)
	}
	devicesMap = s.mergeReadonlyNeighFallback(devicesPath, devicesMap, nowUnix)

	// 合并
	out := make([]map[string]interface{}, 0, len(devicesMap))
	seen := make(map[string]bool, len(devicesMap))
	for mac, devRaw := range devicesMap {
		dev, _ := devRaw.(map[string]interface{})
		if dev == nil {
			continue
		}
		macKey := strings.ToLower(strings.TrimSpace(mac))
		if !simOn && (strings.HasPrefix(macKey, simMACPrefix) || dev["sim"] == true) {
			continue
		}
		seen[macKey] = true
		merged := map[string]interface{}{
			"mac": mac,
		}
		// 复制 devices.json 所有字段
		for k, v := range dev {
			merged[k] = v
		}
		// v5.30 T1b: 存量 devices.json 里的 "null" 之类垃圾名当作没有名字
		// (下面还能退到 dpid 抓到的名字 / 厂商 / MAC); 手动命名不动。
		dropJunkHostname(merged)
		// 规则与执行状态只由规则表和本代内核读回记录提供。
		rule := dpLookupCaseInsensitiveObj(deviceRules, macKey)
		mergeDeviceRule(s.hncDir, macKey, merged, rule, explicitInactive)
		// v5.13: 设备识别结果; hotspotd 没拿到主机名时用 dpid 抓到的(DHCP/mDNS)
		if id := dpiIdent[macKey]; id != nil {
			merged["ident"] = id
			if hn := asString(id["hostname"]); hn != "" && asString(merged["hostname"]) == "" {
				merged["hostname"] = hn
				merged["hostname_src"] = asString(id["hostname_src"])
			}
		}
		// manual name 覆盖(最高优先级). hotfix5: tolerate case differences
		// between hotspotd's devices.json key and rules/names JSON keys.
		nmRaw, ok := namesMap[mac]
		if !ok {
			nmRaw = namesMap[macKey]
		}
		if nm, ok := nmRaw.(string); ok && nm != "" {
			merged["hostname"] = nm
			merged["hostname_src"] = "manual"
		}
		// 黑名单状态
		if blSet[macKey] {
			merged["status"] = "blocked"
		} else if rulesReady {
			merged["status"] = "allowed"
		} else {
			merged["status"] = "unknown"
		}
		// online 判断(与 CoreHub /api/vector_sync 完全同源: isDeviceEntryOnline)
		devIP := strings.TrimSpace(asString(merged["ip"]))
		merged["online"] = !explicitInactive && isDeviceEntryOnline(merged, devIP, nowUnix, shmOnline[macKey])

		// v5.7.0-rc5: attach per-device identified apps (by MAC) from dpid.
		if apps := dpiApps[macKey]; len(apps) > 0 {
			merged["dpi_apps"] = apps
		}
		if la := liveApps[macKey]; len(la) > 0 {
			merged["live_apps"] = la
		}
		if lc := liveCalls[macKey]; lc != nil {
			merged["live_call"] = lc
		}
		if fv, ok := fgViews[macKey]; ok {
			merged["fg"] = fv
		}
		if v, ok := vpnVerdicts[macKey]; ok {
			merged["vpn"] = v
		} else {
			merged["vpn"] = vpnVerdict{Level: "none", WindowSec: int(identVPNWindow / time.Second)}
		}
		if tt, ok := trafficTypes[macKey]; ok {
			merged["traffic_type"] = tt
		} else {
			merged["traffic_type"] = trafficType{Type: ttUnknown, Label: trafficTypeLabels[ttUnknown]}
		}

		// 速率: 只读 RateLoop 发布的快照 (按 macKey 小写索引). 单一采样源 →
		// /api/devices 与 /api/live 永远一致.
		r := ratesSnap[macKey]
		merged["rx_bps"] = r.rxBps
		merged["tx_bps"] = r.txBps

		out = append(out, merged)
	}

	// UI sync hotfix: devices.json only contains currently discovered clients.
	// A device with persistent rules/blacklist can disappear from devices.json after
	// disconnect, making the remote UI look out of sync with rules.json. Append
	// rule-only / blacklist-only entries as offline rows so the UI still shows the
	// configured state and can clear it.
	appendRuleOnly := func(mac string, rule map[string]interface{}) {
		mac = strings.ToLower(strings.TrimSpace(mac))
		if mac == "" || seen[mac] {
			return
		}
		seen[mac] = true
		merged := map[string]interface{}{
			"mac":    mac,
			"ip":     "-",
			"online": false,
			"rx_bps": int64(0),
			"tx_bps": int64(0),
		}
		if rule != nil {
			if ip, ok := rule["ip"]; ok {
				merged["ip"] = ip
			}
			mergeDeviceRule(s.hncDir, mac, merged, rule, explicitInactive)
			// v5.9.1: 虚行补 last_seen —— 前端的"近 N 天活跃"过滤按该字段
			// 判定,缺失时虚行恒被过滤掉(等价于只看在线)。rules.json 的
			// last_seen_persist 由 cleanup_stale_rules.sh 维护,是这里唯一
			// 可用的离线时间来源;取不到就留 0(前端按"很久以前"处理)。
			if v, exists := rule["last_seen_persist"]; exists {
				merged["last_seen"] = v
			}
		}
		if _, exists := merged["last_seen"]; !exists {
			merged["last_seen"] = int64(0)
		}
		nmRaw, ok := namesMap[mac]
		if !ok {
			nmRaw = namesMap[strings.ToUpper(mac)]
		}
		if nm, ok := nmRaw.(string); ok && nm != "" {
			merged["hostname"] = nm
			merged["hostname_src"] = "manual"
		}
		if id := dpiIdent[mac]; id != nil {
			merged["ident"] = id
			if _, named := merged["hostname"]; !named {
				if hn := asString(id["hostname"]); hn != "" {
					merged["hostname"] = hn
					merged["hostname_src"] = asString(id["hostname_src"])
				}
			}
		}
		if blSet[mac] {
			merged["status"] = "blocked"
		} else {
			merged["status"] = "allowed"
		}
		out = append(out, merged)
	}
	if deviceRules != nil {
		for mac, ruleRaw := range deviceRules {
			rule, _ := ruleRaw.(map[string]interface{})
			appendRuleOnly(mac, rule)
		}
	}
	for mac := range blSet {
		appendRuleOnly(mac, nil)
	}
	// v5.9.1: 手动命名过、但没有任何限速/黑名单规则的设备,断开 90s 后被
	// hotspotd 从 devices.json 剔除 → 既无真行也无虚行 → 从 /api/devices
	// 彻底消失,UI 只能回落 MAC 兜底(用户报告的"改的名字没了")。names.json
	// 里有条目本身就是"用户关心这台设备"的证据,同样值得一行离线记录。
	for mac := range namesMap {
		appendRuleOnly(mac, nil)
	}
	// 模拟环境(sim_merge.go): 追加模拟设备行(带 "sim":true); 关闭时直接返回
	out = s.simAppendDevices(out, seen)

	// v6.x: 应用时长上限 / 类别封锁(app_time.go); 只给有配置的设备加这两个字段
	if ctl := s.appControlsByMAC(time.Now()); len(ctl) > 0 {
		for _, d := range out {
			if c := ctl[strings.ToLower(asString(d["mac"]))]; c != nil {
				d["app_time_limits"] = c["app_time_limits"]
				d["category_blocks"] = c["category_blocks"]
			}
		}
	}

	// 按 ip 排序稳定前端显示 · rc3 N-9: 数值序 (避免 .10 < .2 字符串序)
	ipSortKey := func(s string) [4]int {
		var k [4]int
		parts := strings.Split(s, ".")
		if len(parts) == 4 {
			for i := 0; i < 4; i++ {
				n, _ := strconv.Atoi(parts[i])
				k[i] = n
			}
		}
		return k
	}
	sort.Slice(out, func(i, j int) bool {
		ki, kj := ipSortKey(asString(out[i]["ip"])), ipSortKey(asString(out[j]["ip"]))
		for x := 0; x < 4; x++ {
			if ki[x] != kj[x] {
				return ki[x] < kj[x]
			}
		}
		return false
	})

	s.limitCtl.annotateDevices(out, rulesReady)
	for _, row := range out {
		if eff, ok := row["effective"].(map[string]any); ok {
			if err := asString(eff["apply_error"]); err != "" {
				row["apply_error"] = err
			}
		}
	}
	s.annotateMacMerge(out, namesMap) // v5.21: randomized_mac / merge_suggestion / merged_into
	onlineCount := 0
	for _, d := range out {
		if b, _ := d["online"].(bool); b {
			onlineCount++
		}
	}
	hsIface := s.currentHotspotIface()
	hsActive := hotspotActiveFromState(s.hncDir, hsIface, ifaceIPv4(hsIface), onlineCount)
	if s.simActive() {
		hsActive = true
	}
	return http.StatusOK, map[string]interface{}{
		"devices":           out,
		"rules_available":   rulesReady,
		"devices_available": devicesReady,
		"hotspot_active":    hsActive,
		"whitelist_mode":    rulesMap["whitelist_mode"],
		"remote_enabled":    rulesMap["remote_enabled"],
	}
}

// 速率采样周期. hotspotd 最快 ~5s 才刷一次 devices.json 的 rx_bytes (hotspotd.c
// g_last_stats_update<5 return), 所以这里 2s 跑一轮但只在字节真变了才前移基线、重算速率;
// rateIdleZeroSec 内字节没动则沿用上次速率 (跨过 5s 刷新间隔不掉零), 超过则衰减到 0.
const rateIdleZeroSec = 10 // 字节连续 10s 没增长 = 真空闲 → 速率归零

// RateLoop — 单一后台速率采样器. 每 2s 读 devices.json, 算每台 rx_bps/tx_bps 发布到
// s.rates. /api/devices 与 /api/live 都只读 s.rates → hero 与卡片永远同源一致, 速率准.
func (s *server) RateLoop(stop <-chan struct{}) {
	// v5.22: 速率只给界面看 —— 有界面 2s, 无界面 20~30s(power_sched.go rate);
	// 打开界面时活动状态立即翻转, powerWait 马上醒来恢复 2s。
	for last := time.Now(); ; last = time.Now() {
		s.sampleRatesOnce()
		s.notifyBlackboxIfActiveRates()
		if !powerWait(stop, "rate", last, nil) {
			return
		}
	}
}

// sampleRatesOnce — 读一次 devices.json, 对每台用"上次字节有变化的帧"做差分.
// 基线 (lastSamples[mac]) 只在字节变化时前移, ts 记录上次变化时刻 → dt 反映真实
// 流量间隔而非采样间隔, 既不被 hotspotd 5s 刷新拖成 0, 又能在真空闲时衰减归零.
func (s *server) sampleRatesOnce() {
	raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "data", "devices.json"))
	if err != nil {
		return // devices.json 暂缺/半写: 跳过这轮, 保留上次 rates
	}
	devicesMap, _ := raw.(map[string]interface{})
	if devicesMap == nil {
		return
	}
	now := time.Now()

	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	newPrev := make(map[string]rateSample, len(devicesMap))
	newRates := make(map[string]rateOut, len(devicesMap))
	for mac, devRaw := range devicesMap {
		dev, _ := devRaw.(map[string]interface{})
		if dev == nil {
			continue
		}
		macKey := strings.ToLower(mac)
		rxB, _ := toInt64(dev["rx_bytes"])
		txB, _ := toInt64(dev["tx_bytes"])

		prev, hadPrev := s.lastSamples[macKey]
		if !hadPrev {
			// 首见此 MAC: 记基线, 速率 0 (要下一帧字节变化才有速率)
			newPrev[macKey] = rateSample{rxBytes: rxB, txBytes: txB, ts: now}
			newRates[macKey] = rateOut{}
			continue
		}
		if rxB == prev.rxBytes && txB == prev.txBytes {
			// 字节没动 (常遇到 hotspotd 还没刷): 基线不前移; 速率沿用上次, 超空闲阈值才归零
			keep := s.rates[macKey]
			if now.Sub(prev.ts) >= rateIdleZeroSec*time.Second {
				keep = rateOut{}
			}
			newPrev[macKey] = prev
			newRates[macKey] = keep
			continue
		}
		// 字节变了: 用单调时钟距"上次变化时刻"的 dt 算速率(防 NTP 回拨冻速率)
		elapsed := now.Sub(prev.ts)
		var rxBps, txBps int64
		if elapsed >= 0 && elapsed <= 120*time.Second {
			dtSec := elapsed.Seconds()
			if dtSec < 1 {
				dtSec = 1
			}
			drx := rxB - prev.rxBytes
			dtx := txB - prev.txBytes
			if drx < 0 { // 计数器复位 (full_restore -F HNC_STATS)
				drx = 0
			}
			if dtx < 0 {
				dtx = 0
			}
			rxBps = int64(float64(drx) / dtSec)
			txBps = int64(float64(dtx) / dtSec)
		}
		// elapsed>120s 或异常负间隔: 当基线重置, 这轮速率 0
		newPrev[macKey] = rateSample{rxBytes: rxB, txBytes: txB, ts: now}
		newRates[macKey] = rateOut{rxBps: rxBps, txBps: txBps}
	}
	s.lastSamples = newPrev
	s.rates = newRates
}

// dpiAppsByMAC reads dpi_state.json and returns, per lowercased client MAC, a
// compact list of identified apps ({name, category, confidence, count}) from
// that client's top_apps. Missing/malformed dpi_state = empty map (best effort).
// One entry per MAC: if several client-keys share a MAC, the first non-empty wins.
func (s *server) dpiAppsByMAC() map[string][]map[string]interface{} {
	out := map[string][]map[string]interface{}{}
	raw, err := s.jsonCache.read(filepath.Join(s.hncDir, "run", "dpi_state.json"))
	if err != nil {
		return out
	}
	root, ok := raw.(map[string]interface{})
	if !ok {
		return out
	}
	clients, ok := root["clients"].(map[string]interface{})
	if !ok {
		return out
	}
	for _, cRaw := range clients {
		c, ok := cRaw.(map[string]interface{})
		if !ok {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(asString(c["client_mac"])))
		if mac == "" {
			continue
		}
		if _, exists := out[mac]; exists {
			continue // first non-empty entry for this MAC wins
		}
		appsRaw, ok := c["top_apps"].([]interface{})
		if !ok || len(appsRaw) == 0 {
			continue
		}
		// v5.14: 广告/统计 SDK、CDN 等不算应用; 系统服务排在真应用后面;
		// 同级里 10 分钟内出现过的排在更早的前面(dpid 按累计次数排, 会让
		// 很久以前用过的应用一直霸榜)。
		type cand struct {
			a     map[string]interface{}
			tier  int
			fresh bool
			idx   int
		}
		nowSec := time.Now().Unix()
		var cands []cand
		for i, aRaw := range appsRaw {
			a, ok := aRaw.(map[string]interface{})
			if !ok {
				continue
			}
			tier := appTier(asString(a["category"]))
			if tier == tierHidden {
				continue
			}
			ls, _ := a["last_seen"].(float64)
			cands = append(cands, cand{a, tier, nowSec-int64(ls) < 600, i})
		}
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].tier != cands[j].tier {
				return cands[i].tier < cands[j].tier
			}
			if cands[i].fresh != cands[j].fresh {
				return cands[i].fresh
			}
			return cands[i].idx < cands[j].idx
		})
		var apps []map[string]interface{}
		for _, c := range cands {
			a := c.a
			name := asString(a["name"])
			if name == "" {
				continue
			}
			item := map[string]interface{}{"name": name}
			if v, ok := a["category"]; ok {
				item["category"] = v
			}
			if v, ok := a["confidence"]; ok {
				item["confidence"] = v
			}
			if v, ok := a["count"]; ok {
				item["count"] = v
			}
			if v, ok := a["id"]; ok {
				item["id"] = v
			}
			if v, ok := a["last_seen"]; ok {
				item["last_seen"] = v
			}
			apps = append(apps, item)
			if len(apps) >= 5 {
				break
			}
		}
		if len(apps) > 0 {
			out[mac] = apps
		}
	}
	return out
}

// ═══ API: stats ═════════════════════════════════════════════════
// 读 stats_raw.jsonl(今日)+ stats_daily.jsonl(历史)
// Query: ?range=today|week|month|all&mac=<optional>
// 聚合逻辑跟 WebUI v3.9.1 的 aggregateStats 等价,在后端算,前端只画图

func (s *server) apiStats(w http.ResponseWriter, r *http.Request) {
	rangeParam := r.URL.Query().Get("range")
	if rangeParam == "" {
		rangeParam = "today"
	}
	macFilter := strings.ToLower(r.URL.Query().Get("mac"))
	sourceParam := strings.ToLower(r.URL.Query().Get("source"))
	// 只有一个统计源(iptables 采样)。v5.2 的 shadow、v5.10–v5.32 的 dpi(v5.33 删)
	// 与空值一律按 legacy 处理(老客户端不报 400)。
	if sourceParam == "" || sourceParam == "shadow" || sourceParam == "dpi" {
		sourceParam = "legacy"
	}

	if !validRange(rangeParam) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid range"})
		return
	}
	if macFilter != "" && !validMAC(macFilter) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid mac"})
		return
	}
	if !validStatsSource(sourceParam) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid stats source"})
		return
	}

	rawName := "stats_raw.jsonl"
	dailyName := "stats_daily.jsonl"
	rawPath := filepath.Join(s.hncDir, "data", rawName)
	dailyPath := filepath.Join(s.hncDir, "data", dailyName)

	raw := readJSONL(rawPath)
	daily := readJSONL(dailyPath)

	// 过滤 mac(v5.21: 合并过的旧 MAC 的行也算进来; 行本身的 mac 不改, 计数器差分仍按原 MAC 分组)
	if macFilter != "" {
		resolve := macAliasResolver(s.hncDir)
		raw = filterByMACResolved(raw, resolve(macFilter), resolve)
		daily = filterByMACResolved(daily, resolve(macFilter), resolve)
	}

	buckets := aggregate(rangeParam, raw, daily)
	buckets = s.simMergeStats(rangeParam, macFilter, buckets) // 模拟环境; 关闭时原样

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"range":   rangeParam,
		"mac":     macFilter,
		"source":  sourceParam,
		"buckets": buckets,
	})
}

// ═══ API: templates(只读) ══════════════════════════════════════

func (s *server) apiTemplates(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.hncDir, "data", "templates.json")
	data, err := readJSON(path)
	if err != nil {
		// 文件不存在视为空
		data = map[string]interface{}{}
	}
	writeJSON(w, http.StatusOK, data)
}

// ═══ 辅助 ═══════════════════════════════════════════════════════

func readJSON(path string) (interface{}, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v interface{}
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// readJSONL 按行解析,容忍损坏行(rollup 的 awk 也这么做)
func readJSONL(path string) []map[string]interface{} {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]interface{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue // 跳过损坏行
		}
		out = append(out, m)
	}
	return out
}

func setNoStore(w http.ResponseWriter) {
	// UI sync hotfix: all API responses are live state. Do not let WebView/browser
	// heuristic caching serve stale devices/rules/stats after writes.
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	if err := enc.Encode(v); err != nil {
		log.Printf("writeJSON encode: %v", err)
	}
}

func asString(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// toInt64 · JSON 数字 (encoding/json 解出 float64) → int64
func toInt64(v interface{}) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func validRange(r string) bool {
	switch r {
	case "today", "week", "month", "all":
		return true
	}
	return false
}

func validStatsSource(source string) bool {
	switch source {
	case "legacy":
		return true
	}
	return false
}

// validMAC 严格匹配 xx:xx:xx:xx:xx:xx 小写
// 注意: 这是只读 API 的校验,作用是防 query param 被拿来做路径穿越
// 虽然我们不会把 mac 拼到 shell,但保持风格统一和防御性
func validMAC(m string) bool {
	if len(m) != 17 {
		return false
	}
	for i, c := range m {
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// filterByMACResolved 按别名解析后的 MAC 过滤统计行(v5.21 设备合并)。
func filterByMACResolved(rows []map[string]interface{}, mac string, resolve func(string) string) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(rows))
	for _, r := range rows {
		if m, _ := r["mac"].(string); m != "" && resolve(m) == mac {
			out = append(out, r)
		}
	}
	return out
}

// Bucket 聚合结果:label + rx + tx
type Bucket struct {
	Label string `json:"label"`
	RX    int64  `json:"rx"`
	TX    int64  `json:"tx"`
}

// aggregate 按 range 聚合 raw + daily 到桶数组
// 算法跟 WebUI 的 aggregateStats 等价
func aggregate(rangeParam string, raw, daily []map[string]interface{}) []Bucket {
	now := time.Now()
	loc := now.Location()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	todayStr := todayStart.Format("2006-01-02")

	// 今日从 raw 实时算 delta
	// 历史从 daily 读
	if rangeParam == "today" {
		return aggregateToday(raw, todayStart)
	}

	// week / month / all
	var dates []string
	switch rangeParam {
	case "week":
		dates = lastNDates(now, 7)
	case "month":
		dates = lastNDates(now, 30)
	case "all":
		// 从最早 daily 日期到今天,最多 90 天; 先将 earliest 钳制在 today - 89 天,
		// 防止未校时(如 1970-01-01)或异常日期让 datesFromTo 构造超大跨度切片。
		minDate := todayStart.AddDate(0, 0, -89).Format("2006-01-02")
		earliest := todayStr
		for _, d := range daily {
			if ds, _ := d["date"].(string); ds != "" && ds < earliest {
				earliest = ds
			}
		}
		if earliest < minDate {
			earliest = minDate
		}
		dates = datesFromTo(earliest, todayStr)
		if len(dates) > 90 {
			dates = dates[len(dates)-90:]
		}
	}

	// 按 date 聚合 daily
	dmap := make(map[string]*Bucket)
	for _, d := range daily {
		date, _ := d["date"].(string)
		if date == "" {
			continue
		}
		b, ok := dmap[date]
		if !ok {
			b = &Bucket{}
			dmap[date] = b
		}
		b.RX += int64(getFloat(d, "rx"))
		b.TX += int64(getFloat(d, "tx"))
	}

	// 今日用 raw 实时覆盖 daily
	todayBuckets := aggregateToday(raw, todayStart)
	var todayRx, todayTx int64
	for _, b := range todayBuckets {
		todayRx += b.RX
		todayTx += b.TX
	}
	if todayRx > 0 || todayTx > 0 {
		dmap[todayStr] = &Bucket{RX: todayRx, TX: todayTx}
	}

	out := make([]Bucket, 0, len(dates))
	for _, d := range dates {
		b := dmap[d]
		label := d[5:] // MM-DD
		if b == nil {
			out = append(out, Bucket{Label: label})
		} else {
			out = append(out, Bucket{Label: label, RX: b.RX, TX: b.TX})
		}
	}
	return out
}

// aggregateToday 把今日 raw 按小时分桶,每 MAC 独立算 delta 后汇总
func aggregateToday(raw []map[string]interface{}, todayStart time.Time) []Bucket {
	t0 := todayStart.Unix()
	t1 := t0 + 86400
	buckets := make([]Bucket, 24)
	for i := 0; i < 24; i++ {
		buckets[i].Label = twoDigit(i) + ":00"
	}

	// 按 mac 分组,时间排序,算 delta; 取当日零点前最后一条有效 raw 采样作零点基线消除跨零点丢窗
	byMac := make(map[string][]map[string]interface{})
	preMidnight := make(map[string]map[string]interface{})
	for _, r := range raw {
		if r == nil {
			continue
		}
		ts := int64(getFloat(r, "ts"))
		if ts <= 0 || ts >= t1 {
			continue
		}
		mac, _ := r["mac"].(string)
		if mac == "" {
			continue
		}
		if ts < t0 {
			if prev, exists := preMidnight[mac]; !exists || ts >= int64(getFloat(prev, "ts")) {
				preMidnight[mac] = r
			}
			continue
		}
		byMac[mac] = append(byMac[mac], r)
	}
	for mac, arr := range byMac {
		sort.Slice(arr, func(i, j int) bool {
			return getFloat(arr[i], "ts") < getFloat(arr[j], "ts")
		})
		if pre, ok := preMidnight[mac]; ok {
			withBase := make([]map[string]interface{}, 0, len(arr)+1)
			withBase = append(withBase, pre)
			withBase = append(withBase, arr...)
			arr = withBase
		}
		for i := 1; i < len(arr); i++ {
			curRx := int64(getFloat(arr[i], "rx"))
			prevRx := int64(getFloat(arr[i-1], "rx"))
			curTx := int64(getFloat(arr[i], "tx"))
			prevTx := int64(getFloat(arr[i-1], "tx"))
			dRx := curRx - prevRx
			if dRx < 0 {
				dRx = 0
			}
			dTx := curTx - prevTx
			if dTx < 0 {
				dTx = 0
			}
			ts := int64(getFloat(arr[i], "ts"))
			hour := time.Unix(ts, 0).In(todayStart.Location()).Hour()
			if hour >= 0 && hour < 24 {
				buckets[hour].RX += dRx
				buckets[hour].TX += dTx
			}
		}
	}
	return buckets
}

func getFloat(m map[string]interface{}, k string) float64 {
	if v, ok := m[k]; ok {
		if f, ok2 := v.(float64); ok2 {
			return f
		}
	}
	return 0
}

func twoDigit(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func lastNDates(now time.Time, n int) []string {
	out := make([]string, n)
	base := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	for i := 0; i < n; i++ {
		d := base.AddDate(0, 0, -(n - 1 - i))
		out[i] = d.Format("2006-01-02")
	}
	return out
}

func datesFromTo(start, end string) []string {
	ts, err1 := time.Parse("2006-01-02", start)
	te, err2 := time.Parse("2006-01-02", end)
	if err1 != nil || err2 != nil || ts.After(te) {
		return []string{end}
	}
	var out []string
	for d := ts; !d.After(te); d = d.AddDate(0, 0, 1) {
		out = append(out, d.Format("2006-01-02"))
	}
	return out
}

// tokenRevokeIDRe 校验 request 文件里的每行 TokenID(base64url 字符集,
// 与 json_set.sh token_revoke 的入口校验同源)。ALL 单独识别。
var tokenRevokeIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{8,256}$`)

// consumeTokenRevokeRequests 处理 run/token_revoke.request —— shell CLI
// (json_set.sh token_revoke/_all)到 httpd 撤销的桥。v5.9.0 单写者化:
// shell 只追加此文件,httpd 是 remote_tokens.json 唯一写者。
//
// 先处理崩溃或落盘失败留下的 .working。旧批次没有持久化前不能
// 覆盖它；新批次也在内存停用，但请求文件留给下次完整重放。
// 每个批次只保存一次，失败由 SaveLoop 重试。
// v5.9.1: 慢路径全程持 revokeMu —— 否则并发消费者的 Remove(.working) 会
// 删掉另一个 goroutine 刚 rename 出、尚未读取的 .working,该批撤销永久丢失。
// 调用点: 启动时(startup)、middleware 每请求鉴权前(request,ENOENT
// 一次 stat 即返回 —— 保证撤销零延迟生效)、pruneLoop 60s 兜底(poll)。
func (s *server) consumeTokenRevokeRequests(reason string) {
	marker := filepath.Join(s.hncDir, "run", "token_revoke.request")
	work := marker + ".working"

	// v5.9.1 P1: 无锁快路径 —— marker 与 .working 都 ENOENT 直接返回。
	// 这是 middleware 每请求调用的常态(两次 stat,与下方 SyncIfChanged 同级
	// 开销),不进临界区、不与任何请求排队。漏检不丢数据:此刻才被 shell
	// 追加出来的 marker 完好留在盘上,由下一个请求或 60s poll 消费。
	_, errWork := os.Lstat(work)
	_, errMarker := os.Lstat(marker)
	if os.IsNotExist(errWork) && os.IsNotExist(errMarker) {
		return
	}

	s.revokeMu.Lock()
	defer s.revokeMu.Unlock()
	apply := func(path string, consume bool) bool {
		before, err := os.Lstat(path)
		if err != nil {
			return os.IsNotExist(err)
		}
		data, _, err := readBackupRegular(path, 64<<10)
		if err != nil {
			log.Printf("token_revoke (%s): queue retained: %v", reason, err)
			return false
		}
		var ids []string
		all := false
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "ALL" {
				all = true
				break
			}
			if tokenRevokeIDRe.MatchString(line) {
				ids = append(ids, line)
			}
		}
		n, err := s.tokens.revoke(ids, all)
		if err != nil {
			log.Printf("token_revoke (%s): save failed; queue retained: %v", reason, err)
			return false
		}
		if n > 0 {
			log.Printf("token_revoke (%s): revoked %d", reason, n)
		}
		if !consume {
			return true
		}
		after, err := os.Lstat(path)
		if err != nil || !sameTokenFile(before, after) {
			return false
		}
		if err := os.Remove(path); err != nil {
			log.Printf("token_revoke (%s): cleanup failed: %v", reason, err)
			return false
		}
		return true
	}

	// 存储不可写时，已处理的队列不应每个 HTTP 请求都反复写盘。
	// 新的撤销请求与定时补偿不受限制。
	if reason == "request" && os.IsNotExist(errMarker) && s.tokens.pendingRevocation() {
		return
	}
	if !apply(work, true) {
		if _, err := os.Lstat(marker); err == nil {
			apply(marker, false)
		}
		return
	}
	if st, err := os.Lstat(marker); err != nil || !st.Mode().IsRegular() {
		return
	}
	if err := os.Rename(marker, work); err != nil {
		return
	}
	apply(work, true)
}

// pruneLoop Patch 2.b: 监视 $RUN/httpd_prune_request marker 触发 tokens.Prune()
// 也每 24 小时无条件跑一次。
// json_set.sh token_prune 命令会 touch 这个 marker 通知 httpd 清理过期 token。
func (s *server) pruneLoop(stop <-chan struct{}) {
	markerPath := filepath.Join(s.hncDir, "run", "httpd_prune_request")
	pollTicker := time.NewTicker(60 * time.Second)
	defer pollTicker.Stop()
	dailyTicker := time.NewTicker(24 * time.Hour)
	defer dailyTicker.Stop()

	doPrune := func(reason string) {
		n, err := s.tokens.Prune()
		if err != nil {
			log.Printf("prune (%s): error: %v", reason, err)
			return
		}
		if n > 0 {
			log.Printf("prune (%s): removed %d expired tokens", reason, n)
		}
	}

	for {
		select {
		case <-stop:
			return
		case <-pollTicker.C:
			// v5.9.0: 60s 兜底清扫撤销请求(主路径在 middleware 每请求消费,
			// 这里只防"httpd 空闲无请求时 request 文件滞留")
			s.consumeTokenRevokeRequests("poll")
			if _, err := os.Stat(markerPath); err == nil {
				doPrune("marker")
				_ = os.Remove(markerPath)
			}
		case <-dailyTicker.C:
			doPrune("daily")
		}
	}
}

const runBinUnlimitedMaxBytes = 512 * 1024

type cappedExecBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *cappedExecBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := w.limit - w.buf.Len()
	if rem <= 0 {
		w.overflow = true
		return origLen, nil
	}
	if len(p) > rem {
		w.overflow = true
		_, _ = w.buf.Write(p[:rem])
		return origLen, nil
	}
	_, _ = w.buf.Write(p)
	return origLen, nil
}

// runBinUnlimited 与 runBin 具有相同的 argv/env/超时防护, 但输出上限放宽至 512KB,
// 专供 json_health_panel.sh 与 dpi_rules_import.sh --export 等大 JSON 只读输出使用。
func runBinUnlimited(hncDir, script string, args ...string) (int, string) {
	timeoutSec := execTimeoutSec
	switch script {
	case "dpi_rules_import.sh":
		timeoutSec = 30
	case "json_health_panel.sh":
		timeoutSec = 25
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmdArgs := append([]string{hncDir + "/bin/" + script}, args...)
	cmd := hardenCmd(exec.CommandContext(ctx, "sh", cmdArgs...))
	cmd.Env = hubAppendAndroidEnv(
		"HNC_DIR="+hncDir,
		"HNC="+hncDir,
		"PATH="+hncExecPATH,
	)
	outBuf := &cappedExecBuffer{limit: runBinUnlimitedMaxBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err := cmd.Run()
	rc := 0
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return 124, "timeout after " + strconv.Itoa(timeoutSec) + "s"
		} else if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			rc = -1
		}
	}
	s := outBuf.buf.String()
	if outBuf.overflow {
		cut := len(s)
		for cut > 0 && !utf8.RuneStart(s[cut-1]) {
			cut--
		}
		if cut > 0 {
			r, sz := utf8.DecodeRuneInString(s[cut-1:])
			if r == utf8.RuneError && sz == 1 {
				cut--
			} else {
				cut = cut - 1 + sz
			}
		}
		if cut <= 0 {
			s = strings.ToValidUTF8(s, "\uFFFD") + "..."
		} else {
			s = s[:cut] + "..."
		}
	}
	return rc, s
}

// apiJSONHealth v5.36.0: 为远程浏览器访问 /json-health.html 提供只读 HTTP 诊断摘要
func (s *server) apiJSONHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]interface{}{"ok": false, "error": "GET only"})
		return
	}
	rc, out := runBinUnlimited(s.hncDir, "json_health_panel.sh")
	trimmed := strings.TrimSpace(out)
	if idx := strings.Index(trimmed, "{"); idx >= 0 {
		var payload map[string]interface{}
		if json.Unmarshal([]byte(trimmed[idx:]), &payload) == nil {
			writeJSON(w, http.StatusOK, payload)
			return
		}
	}
	files := map[string]string{}
	overall := "ok"
	for _, name := range []string{"rules.json", "device_names.json", "templates.json", "remote_tokens.json", "devices.json"} {
		b, err := os.ReadFile(filepath.Join(s.hncDir, "data", name))
		if err != nil {
			files[name] = "missing"
			if name == "rules.json" {
				overall = "warn"
			}
			continue
		}
		var tmp interface{}
		if json.Unmarshal(b, &tmp) == nil {
			files[name] = "ok"
		} else {
			files[name] = "bad"
			overall = "fail"
		}
	}
	_, hasTC := os.Stat(filepath.Join(s.hncDir, "run", "tc_state.json"))
	_, hasCap := os.Stat(filepath.Join(s.hncDir, "run", "capabilities.json"))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":                  true,
		"timestamp":           time.Now().Unix(),
		"overall":             overall,
		"json_doctor_rc":      strconv.Itoa(rc),
		"json_doctor_message": trimmed,
		"files":               files,
		"backup_count":        0,
		"latest_backup":       "",
		"has_tc_state":        hasTC == nil,
		"has_capabilities":    hasCap == nil,
	})
}
