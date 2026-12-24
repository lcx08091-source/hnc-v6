package main

import (
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

func TestRadioFailoverKeepsWatchingOriginalCard(t *testing.T) {
	for _, role := range []string{"0 1", "1 1", "2 1"} {
		t.Run(role, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := testPhone(t)
				s := p.server()
				trialOp(t, s, "disable_nr", selectedTicket(t, s, 2), "trial")
				p.role = role
				p.links = [2]string{"UP", "DOWN"}
				stop := make(chan struct{})
				go s.radioTrialLoop(stop)
				defer func() { close(stop); synctest.Wait() }()
				synctest.Wait()
				time.Sleep(9 * time.Second)
				synctest.Wait()
				if trialOp(t, s, "state", "", "trial").CanKeep {
					t.Fatal("keeping a disconnected card")
				}
				time.Sleep(11 * time.Second)
				synctest.Wait()
				v := trialOp(t, s, "state", "", "restored")
				if v.CanKeep || len(p.writes) != 2 || p.masks != [2]int{790535, 790535} {
					t.Fatal("failover suppressed restoration", v)
				}
			})
		})
	}
}

func TestRadioFailoverInvalidateDDS(t *testing.T) {
	r := testModem(t)
	s := r.server()
	c := s.radioTrial
	h := http.HandlerFunc(s.apiRadioLock)
	r.phone.role = "1 1"
	v := probeRig(t, h, 1, "qmi")
	r.phone.role = "2 2"
	body := lockBody(v, `"family":"sa","bands":[78]`)
	if status := lockPost(t, h, body, 409); status.State != "conflict" || c.trial != nil || len(r.writes) != 0 {
		t.Fatal("stale preflight sent", status)
	}
	// Same race after the record was written but before the worker started.
	r.phone.role = "1 1"
	c.modem.nextProbe = time.Time{}
	v = probeRig(t, h, 1, "qmi")
	p, _, _, why := c.modem.offer.proposal(radioLockRequest{Op: "apply", Token: v.Token, Slot: 1, Family: "sa", Bands: []int{78}})
	p.WatchUntil = time.Now().Add(time.Minute).UnixMilli()
	if why != "" || c.save(p) != nil {
		t.Fatal("setup", why)
	}
	d := newRadioTrialController(c.dir)
	s.radioTrial = d
	r.install(s)
	j := qmibands.ControlJob{Op: "apply", Plan: p.Modem.QMI}
	if !d.workerOwns(t.Context(), j) {
		t.Fatal("stable mapping rejected")
	}
	r.phone.role = "2 2"
	if d.workerOwns(t.Context(), j) {
		t.Fatal("worker ignored conflicting DDS")
	}
}

func TestRadioFailoverBetweenOfferAndStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := testPhone(t)
		s := p.server()
		token := selectedTicket(t, s, 1)
		p.role = "1 2"
		p.links[0] = "UP"
		trialOp(t, s, "disable_nr", token, "trial")
		p.links[0] = "DOWN"
		stop := make(chan struct{})
		go s.radioTrialLoop(stop)
		defer func() { close(stop); synctest.Wait() }()
		synctest.Wait()
		time.Sleep(20 * time.Second)
		synctest.Wait()
		trialOp(t, s, "state", "", "restored")
		if len(p.writes) != 2 || p.masks[0] != 790535 {
			t.Fatal("used stale link instead of the connection at dispatch")
		}
	})
}
