package main

import "net/http"

// v6.1.1 (HNC-01/03/04/08): 写操作的结构化结果。
//
// 旧客户端只读 ok/error/detail, 这里新增的字段全部 omitempty, 已有字段语义不变:
//   - status: 本次写操作的整体结论(actionStatus* 常量)
//   - steps:  按方向 / 协议栈 / 表细分的每一步状态(actionStep* 常量)
//
// 约定: 请求未被完全满足时, 要么 ok=false, 要么 status=partial;
// 绝不能让只看 ok 的旧客户端把「部分完成 / 待同步 / 不支持」误报成完整成功。

const (
	// actionStatusPendingSync 已写入持久化配置, 等设备上线 / 下一轮补挂。
	actionStatusPendingSync = "pending_sync"
	// actionStatusApplied 已下发到内核(未读回核验)。
	actionStatusApplied = "applied"
	// actionStatusVerified 已读回核验, 内核状态与请求一致。
	actionStatusVerified = "verified"
	// actionStatusPartial 部分完成: 至少一个方向 / 协议栈 / 表未生效。
	actionStatusPartial = "partial"
	// actionStatusUnsupported 当前内核 / ROM 不支持, 未做任何修改。
	actionStatusUnsupported = "unsupported"
	// actionStatusFailed 下发失败。
	actionStatusFailed = "failed"
)

const (
	actionStepApplied       = "applied"
	actionStepPartial       = "partial"
	actionStepPending       = "pending"
	actionStepVerified      = "verified"
	actionStepUnsupported   = "unsupported"
	actionStepUnknown       = "unknown"
	actionStepFailed        = "failed"
	actionStepSkipped       = "skipped"
	actionStepCompensated   = "compensated"
	actionStepNotApplicable = "not_applicable"
)

// withStatus / withStep 返回带结构化结果的副本(actionResp 是值类型, 不改调用方)。
func (r actionResp) withStatus(status string) actionResp {
	r.Status = status
	return r
}

func (r actionResp) withStep(key, state string) actionResp {
	if r.Steps == nil {
		r.Steps = map[string]string{}
	}
	r.Steps[key] = state
	return r
}

func (r actionResp) stepState(key string) string {
	if r.Steps == nil {
		return ""
	}
	return r.Steps[key]
}

// actionHTTPStatus 把失败响应映射成 HTTP 状态码(从 handleAction 抽出, 便于单测)。
// HNC-03: "unsupported" 是客户端可识别的能力错误, 不能默认落到 500。
func actionHTTPStatus(resp actionResp) int {
	if resp.OK {
		return http.StatusOK
	}
	switch {
	case resp.Error == "diagnostic busy":
		return http.StatusTooManyRequests
	case resp.Status == actionStatusPendingSync && resp.stepState("scan") == actionStepPending:
		return http.StatusAccepted
	case resp.Error == "dpi rebind failed" && resp.Status == actionStatusPendingSync && resp.stepState("binding") == actionStepPending:
		// 采集停用、热点空闲或采集器尚未就绪。保留 ok=false 和待同步提示，
		// 旧版 WebUI 遇到 409 会按操作冲突跳过本次状态刷新。
		return http.StatusAccepted
	case resp.Error == "unknown action",
		resp.Error == "bad params",
		resp.Error == "protected mac",
		resp.Error == "protected_uid",
		resp.Error == "protected_package",
		resp.Error == "unsupported",
		isBadParamErr(resp.Error):
		return http.StatusBadRequest
	case resp.Error == "forbidden":
		return http.StatusForbidden
	case resp.Error == "tc_busy", // 其他调度操作尚未释放队列锁，可重试
		resp.Error == "conflict",     // v5.21 device_merge: 目标已有不同设置, 需 force
		resp.Error == "self_lockout": // v5.22 webui_access_set: 会把请求者自己锁在外面
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}
