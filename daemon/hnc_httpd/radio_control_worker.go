package main

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"time"

	"hnc_httpd/internal/qmibands"
)

const modemWorkerArg = "-internal-radio-control"
const modemPipeLimit = 16 << 10

type modemWorker func(context.Context, qmibands.ControlJob) qmibands.ControlResult

// Only the default protected installation can dispatch the private worker.
// No request-controlled executable, path, packet or identity is accepted.
// Reopen the journal and recheck the typed subscription in the worker before
// touching QRTR. The worker independently rereads UIM and both NAS profiles.
func radioControlWorker() int {
	if runtime.GOOS != "android" || os.Geteuid() != 0 {
		return 1
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, modemPipeLimit+1))
	defer clear(raw)
	var job qmibands.ControlJob
	if err != nil || len(raw) > modemPipeLimit || json.Unmarshal(raw, &job, json.RejectUnknownMembers(true)) != nil {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if radioPlatform(ctx, androidRadioCmd) != "qualcomm" {
		return emitControlResult(qmibands.ControlResult{State: qmibands.Missing, NotSent: true})
	}
	// The verified GW→logical routing applies to a single modem DSDS or
	// single-SIM installation, never to two active modems or a third stack.
	mode, err := androidRadioCmd(ctx, "getprop", "persist.radio.multisim.config")
	if err != nil || !knownModemMode(mode) {
		return emitControlResult(qmibands.ControlResult{State: qmibands.Ambiguous, NotSent: true})
	}
	if job.Op == "serving" {
		c := newRadioTrialController("/data/local/hnc")
		if !c.canReadServing(ctx, job.RF) {
			return emitControlResult(qmibands.ControlResult{State: qmibands.Denied})
		}
	} else if job.Op == "rf" {
		// Do not let direct invocation of the private helper bypass
		// location access or read from an unconfirmed SIM route.
		c := newRadioTrialController("/data/local/hnc")
		if !job.RF.Valid() || c.loadFailed || c.trial != nil || !c.rfAllowed(ctx, job.RF) {
			return emitControlResult(qmibands.ControlResult{State: qmibands.Denied})
		}
	} else if job.Op != "probe" {
		c := newRadioTrialController("/data/local/hnc")
		if !c.workerOwns(ctx, job) {
			return emitControlResult(qmibands.ControlResult{State: qmibands.Ambiguous, NotSent: true})
		}
	}
	return emitControlResult(qmibands.Control(ctx, job))
}
func emitControlResult(result qmibands.ControlResult) int {
	if !result.Valid() {
		return 1
	}
	b, e := json.Marshal(result)
	if e != nil || len(b) > modemPipeLimit {
		return 1
	}
	defer clear(b)
	if _, e = os.Stdout.Write(b); e != nil {
		return 1
	}
	return 0
}

func knownModemMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "ssss", "dsds", "single":
		return true
	}
	return false
}

// An in-flight measurement is allowed only on the same journal and
// exact applied snapshot. Recovery itself never requires location.
func (c *radioTrialController) canReadServing(ctx context.Context, q *qmibands.RFQuery) bool {
	if !q.Valid() || c.loadFailed {
		return false
	}
	m, _, why := c.servingMap(ctx)
	slot := q.Base.UIM[q.Client-1]
	if why != "" || m.frame.active != slot || routedClient(m, &q.Base, slot) != q.Client {
		return false
	}
	if p := c.trial; p != nil {
		return p.Modem != nil && !p.Modem.Displaced && p.Modem.Current && p.Modem.QMI != nil && p.Modem.QMI.Client == q.Client &&
			p.Slot == slot && p.ID == m.frame.slots[slot-1].binding && p.Attempts == 0 &&
			p.Modem.QMI.Applied(q.Base) && c.ownsRecord()
	}
	return true
}

func (c *radioTrialController) workerOwns(ctx context.Context, j qmibands.ControlJob) bool {
	p := c.trial
	if c.loadFailed || c.bridge == nil || p == nil || p.Modem == nil || p.Modem.Displaced || p.Modem.QMI == nil || j.Plan == nil ||
		!reflect.DeepEqual(p.Modem.QMI, j.Plan) {
		return false
	}
	if j.Op == "apply" {
		if p.Attempts != 0 || radioRemaining(c.uncertainUntil) <= 0 || p.Modem.Current != (j.Source74 != nil) {
			return false
		}
	} else if j.Op != "restore" || p.Attempts == 0 {
		return false
	}
	m, msg := c.modemCard(ctx, p, j.Op == "restore")
	if j.Op == "apply" && p.Modem.Current {
		live, rat, why := c.servingMap(ctx)
		if why != "" || rat != servingRAT(j.Basis74) || live.frame.active != p.Slot ||
			!sameCards(m, live) || routedClient(live, &j.Plan.Base, p.Slot) != j.Plan.Client {
			return false
		}
	}
	if j.Op == "restore" {
		now := j.Plan.Base
		now.DataRoute = j.RestoreRoute
		if routedClient(m, &now, p.Slot) != j.Plan.Client {
			return false
		}
	}
	return msg == "" && c.ownsRecord() && ctx.Err() == nil
}

func androidModem(ctx context.Context, job qmibands.ControlJob) qmibands.ControlResult {
	fail := qmibands.ControlResult{State: qmibands.Unavailable, NotSent: true}
	if runtime.GOOS != "android" || os.Geteuid() != 0 {
		return fail
	}
	hard, cancel := context.WithTimeout(ctx, 11*time.Second)
	defer cancel()
	raw, err := json.Marshal(job)
	if err != nil || len(raw) > modemPipeLimit {
		return fail
	}
	defer clear(raw)
	cmd := hardenCmd(exec.CommandContext(hard, "/proc/self/exe", modemWorkerArg))
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Env = hubSanitizedAndroidEnv()
	cmd.Stdin = bytes.NewReader(raw)
	out, over, err := captureRadioChild(hard, cmd, modemPipeLimit)
	defer clear(out)
	// A canceled Start is conclusive. Once the child exists, only a
	// validated response can distinguish early refusal from a lost SET.
	fail.NotSent = cmd.Process == nil
	var v qmibands.ControlResult
	if hard.Err() != nil {
		fail.State = qmibands.Timeout
		return fail
	}
	read := job.Op == "probe" || job.Op == "rf" || job.Op == "serving"
	if err != nil || over || json.Unmarshal(out, &v, json.RejectUnknownMembers(true)) != nil || !v.Valid() ||
		read && v.Sent || v.State == qmibands.Observed && (!read != v.Ack || (job.Op == "rf") != (v.RF != nil) || (job.Op == "serving") != (v.Serving != nil)) {
		return fail
	}
	return v
}
