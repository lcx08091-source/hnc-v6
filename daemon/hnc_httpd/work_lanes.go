package main

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// work_lanes.go — HNC-06: 真实执行路径的观测(不是测试舱壁)。
//
// 背景(交接清单 HNC-06): DataplaneBulkhead / StorageBulkhead 有创建、启动、关闭和健康读取,
// 但非测试代码里没有向这两者提交生产任务; 实际写操作另经 DataplaneActor、设备原生函数、Shell 和 rulesStore。
// 空队列健康只表明该队列未阻塞, 不能据此推断业务正常。
//
// 这里给真实执行路径加「工作车道(work lane)」观测: 覆盖范围 / 是否启用 / 最近成功 / 最近失败 /
// 积压 / 超时, 并原样暴露给 /api/vector_sync。空闲不算故障; 未接入的车道不报业务正常。

// WorkLaneHealth 单条工作车道的只读快照。
type WorkLaneHealth struct {
	Name     string `json:"name"`
	Coverage string `json:"coverage"`
	Enabled  bool   `json:"enabled"`

	Submitted  uint64 `json:"submitted"`
	Completed  uint64 `json:"completed"`
	Failed     uint64 `json:"failed"`
	Timeouts   uint64 `json:"timeouts"`
	Rejected   uint64 `json:"rejected"`
	InFlight   int64  `json:"in_flight"`
	QueueDepth int    `json:"queue_depth"`
	Running    int64  `json:"running"`
	QueuePeak  int    `json:"queue_peak"`

	LastSuccessUnix int64  `json:"last_success_unix,omitempty"`
	LastFailureUnix int64  `json:"last_failure_unix,omitempty"`
	LastResult      string `json:"last_result,omitempty"`
	LastError       string `json:"last_error,omitempty"`
	LastDurationUs  int64  `json:"last_duration_us"`
}

// 铁律: 所有 64 位原子字段严格置于结构体开头(offset 0, 8, 16 ...), 否则 32 位 ARMv7 上
// 64 位原子访问会因未 8 字节对齐而触发 arm32 对齐门禁(见 arm32_align_gate_test.go)。
type workLane struct {
	submitted atomic.Uint64 // offset 0
	completed atomic.Uint64 // offset 8
	failed    atomic.Uint64 // offset 16
	timeouts  atomic.Uint64 // offset 24
	rejected  atomic.Uint64 // offset 32
	inFlight  atomic.Int64  // offset 40
	queuePeak atomic.Int64  // offset 48

	lastSuccessUnix atomic.Int64 // offset 56
	lastFailureUnix atomic.Int64 // offset 64
	lastDurNs       atomic.Int64 // offset 72
	running         atomic.Int64 // offset 80

	enabled  atomic.Bool
	name     string
	coverage string

	errMu      sync.Mutex
	actors     map[*DataplaneActor]struct{} // 只在创建、关闭和读取快照时访问。
	lastErr    string
	lastResult string
}

var (
	workLanesMu sync.RWMutex
	workLanes   = make(map[string]*workLane, 8)
)

func registerWorkLane(name, coverage string, enabled bool) *workLane {
	workLanesMu.Lock()
	defer workLanesMu.Unlock()
	if l, ok := workLanes[name]; ok {
		return l
	}
	l := &workLane{name: name, coverage: coverage}
	l.enabled.Store(enabled)
	workLanes[name] = l
	return l
}

// 真实执行路径的四条车道(包级变量: 热路径不加锁)。
var (
	laneDataplaneActor = registerWorkLane("dataplane_actor",
		"所有原生数据面写操作(单写者 Actor 串行执行, 保留单写者与跨进程锁)", true)
	laneRulesStore = registerWorkLane("rules_store",
		"data/rules.json 原子读-改-写(进程内互斥 + 跨进程 flock)", true)
	laneShellExec = registerWorkLane("shell_exec",
		"所有 bin/*.sh 外部命令(脚本回退与脚本恢复)", true)
	laneSideEffects = registerWorkLane("dataplane_side_effects",
		"异步数据面副作用(clsact 同步 / v6 同步派发 / app_limits 脏标记), 经 DataplaneBulkhead 隔离队列执行", true)
)

// begin 记录一次真实执行开始; 返回的 finish 必须且只能被调用一次。
func (l *workLane) begin() func(error) {
	if l == nil || !l.enabled.Load() {
		return func(error) {}
	}
	l.submitted.Add(1)
	l.inFlight.Add(1)
	start := time.Now()
	var once sync.Once
	return func(err error) {
		once.Do(func() {
			l.inFlight.Add(-1)
			l.lastDurNs.Store(int64(time.Since(start)))
			l.errMu.Lock()
			defer l.errMu.Unlock()
			if err == nil {
				l.lastResult = "ok"
				l.completed.Add(1)
				l.lastSuccessUnix.Store(time.Now().Unix())
				return
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBulkheadTimeout) {
				l.timeouts.Add(1)
			}
			l.failed.Add(1)
			l.lastFailureUnix.Store(time.Now().Unix())
			l.lastResult = "failed"
			l.lastErr = err.Error()
		})
	}
}

// 峰值保留成功入队后或快照读取时实际观测到的最大等待数。
func (l *workLane) observeQueue(depth int) {
	for peak := l.queuePeak.Load(); int64(depth) > peak; peak = l.queuePeak.Load() {
		if l.queuePeak.CompareAndSwap(peak, int64(depth)) {
			break
		}
	}
}

// markRejected 记录「任务没能进入隔离队列」(队列满 / 熔断), 不算业务失败但必须可见。
func (l *workLane) markRejected(err error) {
	if l == nil {
		return
	}
	l.rejected.Add(1)
	if err != nil {
		l.errMu.Lock()
		l.lastErr = err.Error()
		l.errMu.Unlock()
	}
}

func (l *workLane) health() WorkLaneHealth {
	if l == nil {
		return WorkLaneHealth{}
	}
	l.errMu.Lock()
	defer l.errMu.Unlock()
	inFlight := l.inFlight.Load()
	running, depth := inFlight, 0
	if l == laneDataplaneActor {
		// 在途包括提交后等待回执的请求，等待数只来自尚可执行的队列。
		running = l.running.Load()
		for a := range l.actors {
			if a.closedFlag.Load() == 0 {
				depth += len(a.reqCh)
			}
		}
		l.observeQueue(depth)
	}
	return WorkLaneHealth{
		Name:            l.name,
		Coverage:        l.coverage,
		Enabled:         l.enabled.Load(),
		Submitted:       l.submitted.Load(),
		Completed:       l.completed.Load(),
		Failed:          l.failed.Load(),
		Timeouts:        l.timeouts.Load(),
		Rejected:        l.rejected.Load(),
		InFlight:        inFlight,
		Running:         running,
		QueueDepth:      depth,
		QueuePeak:       int(l.queuePeak.Load()),
		LastSuccessUnix: l.lastSuccessUnix.Load(),
		LastFailureUnix: l.lastFailureUnix.Load(),
		LastError:       l.lastErr,
		LastResult:      l.lastResult,
		LastDurationUs:  l.lastDurNs.Load() / int64(time.Microsecond),
	}
}

// snapshotWorkLanes 返回全部车道的只读快照(供 /api/vector_sync 暴露)。
func snapshotWorkLanes() map[string]WorkLaneHealth {
	workLanesMu.RLock()
	names := make([]*workLane, 0, len(workLanes))
	for _, l := range workLanes {
		names = append(names, l)
	}
	workLanesMu.RUnlock()
	out := make(map[string]WorkLaneHealth, len(names))
	for _, l := range names {
		out[l.name] = l.health()
	}
	return out
}

// bulkheadCoverage 标明每个舱壁的覆盖范围与是否已接入生产任务。
// 未接入的舱壁 Healthy 只表示队列未阻塞, 不代表业务正常。
func bulkheadCoverage(name string) (bool, string) {
	switch name {
	case "dataplane":
		return true, "异步数据面副作用(经隔离队列); 真实写操作另由 work_lanes 的 dataplane_actor / shell_exec / rules_store 观测"
	case "storage":
		return false, "未接入生产任务: rules.json 写入必须持跨进程锁, 不可跨队列投递; 真实写盘见 work_lanes.rules_store"
	case "dpi_shm":
		return true, "DPI shm 向量读取"
	case "android_bridge":
		return true, "Android 桥接命令"
	default:
		return false, ""
	}
}

func applyBulkheadCoverage(bhMap map[string]BulkheadHealth) {
	for name, bh := range bhMap {
		wired, coverage := bulkheadCoverage(name)
		bh.Wired = wired
		bh.Coverage = coverage
		bhMap[name] = bh
	}
}
