package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"
	"unicode/utf8"
)

// 解析完整媒体类型。application/json-patch+json 等有独立语义，不能按前缀放行。
func jsonContentType(r *http.Request) bool {
	types := r.Header.Values("Content-Type")
	if len(types) != 1 {
		return false
	}
	media, _, err := mime.ParseMediaType(types[0])
	return err == nil && media == "application/json"
}

// 较小的独立 POST 各自使用 Decoder，部分接口不读正文。统一在产生副作用之前
// 检查完整字节、长度和单个 JSON 对象，防止只读第一个值时忽略请求余下部分。
func readMutationObject(w http.ResponseWriter, r *http.Request, limit int64) bool {
	if r.Body == nil {
		writeActionResp(w, 400, actionResp{Error: "bad json"})
		return false
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	b, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeActionResp(w, http.StatusRequestEntityTooLarge, actionResp{Error: "request too large"})
		} else {
			writeActionResp(w, http.StatusBadRequest, actionResp{Error: "request read failed"})
		}
		return false
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(b) || !json.Valid(b) {
		writeActionResp(w, http.StatusBadRequest, actionResp{Error: "bad json"})
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	return true
}

func (s *server) rejectExpiredAction(w http.ResponseWriter, r *http.Request) bool {
	if r.Context().Err() != nil {
		writeActionResp(w, http.StatusRequestTimeout, actionResp{Error: "request cancelled", Detail: "请求已取消，未执行"})
		return true
	}
	if s.draining.Load() {
		writeActionResp(w, http.StatusServiceUnavailable, actionResp{Error: "service shutting down", Detail: "服务正在停止，未执行"})
		return true
	}
	if s.manualRepair.Load() {
		writeActionResp(w, http.StatusConflict, actionResp{Error: "repair_busy", Detail: "限速修复进行中，本次操作未提交，请稍后重试"})
		return true
	}
	return false
}

// 延长个别有明确耗时上界的响应，避免已写入配置后才被普通 HTTP 写时限截断。
// 无底层连接的内存记录器不实现 deadline。真实连接设置失败应在提交前退出。
func setActionWriteBudget(w http.ResponseWriter, budget time.Duration) bool {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeActionResp(w, http.StatusServiceUnavailable, actionResp{Error: "response unavailable", Detail: "无法设置响应超时，本次操作未执行"})
		return false
	}
	return true
}

func prepareControlResponse(w http.ResponseWriter, name string) bool {
	switch name {
	case "rmac_policy_set", "client_isolation_set":
		return setActionWriteBudget(w, 50*time.Second)
	case "debug_bundle":
		return setActionWriteBudget(w, 100*time.Second)
	case "bl_add", "bl_del", "cleanup_rules", "cleanup_offline_confirmed", "cleanup_offline_devices", "encdns_set", "conn_block_add", "conn_block_del", "app_time_limit_set", "app_time_limit_del", "category_block_set":
		return setActionWriteBudget(w, 90*time.Second)
	case "delay_set", "delay_clear", "rule_sqm":
		// 设置、方向回读、失败恢复、SQM 及标记核实。
		return setActionWriteBudget(w, queueResponseBudget)
	case "device_merge", "device_unmerge":
		// 同步新旧两端的规则和白名单，失败时还需核实回滚。
		return setActionWriteBudget(w, 420*time.Second)
	}
	return true
}

// 恢复可能涉及多台设备。只延长已获得独占权的这次响应，保留普通请求的写超时。
// 不让其它点击在长事务后突然写入，也不排队启动第二次全量恢复。
func (s *server) lockRepairForHTTP(w http.ResponseWriter, r *http.Request) bool {
	if !s.actionMu.TryLock() {
		writeActionResp(w, http.StatusConflict, actionResp{Error: "repair_busy", Detail: "有其他操作正在提交，请稍后再修复限速"})
		return false
	}
	if !setActionWriteBudget(w, 170*time.Second) {
		s.actionMu.Unlock()
		return false
	}
	if s.rejectExpiredAction(w, r) {
		s.actionMu.Unlock()
		return false
	}
	s.manualRepair.Store(true)
	return true
}

// 热路径无等待、无额外 goroutine。只在排队阶段可取消。
// 一旦进入串行写事务，必须完成回读或回滚，不能在半途抛弃已写入的状态。
func (s *server) lockActionForHTTP(w http.ResponseWriter, r *http.Request) bool {
	if s.rejectExpiredAction(w, r) {
		return false
	}
	if !s.actionMu.TryLock() {
		deadline := time.Now().Add(12 * time.Second)
		delay := 5 * time.Millisecond
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-r.Context().Done():
			case <-timer.C:
			}
			if s.rejectExpiredAction(w, r) {
				return false
			}
			if time.Until(deadline) <= 0 {
				w.Header().Set("Retry-After", "1")
				writeActionResp(w, http.StatusServiceUnavailable, actionResp{Error: "action busy", Detail: "上一操作仍在执行，本次请求未执行"})
				return false
			}
			if s.actionMu.TryLock() {
				break
			}
			delay = min(100*time.Millisecond, delay*2)
			timer.Reset(delay)
		}
	}
	if s.rejectExpiredAction(w, r) {
		s.actionMu.Unlock()
		return false
	}
	return true
}
