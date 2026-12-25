package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc_httpd/internal/qmibands"
)

func observeBody(o radioLockStatus) string {
	return fmt.Sprintf(`{"op":"observe","slot":%d,"token":%q}`, o.Slot, o.Token)
}

func TestRadioRFUsesBoundClient(t *testing.T) {
	for slot := 1; slot <= 2; slot++ {
		t.Run(fmt.Sprint(slot), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				h := http.HandlerFunc(s.apiRadioLock)
				c := s.radioTrial
				o := probeRig(t, h, slot, "qmi")
				expiry := c.modem.offer.expires
				if !o.CanReadRF || o.RF != nil || r.rfReads != 0 {
					t.Fatal("implicit observation")
				}
				q := observeBody(o)
				req := notifReq621("POST", lockPath, q)
				req.RemoteAddr = "192.0.2.41:443"
				if featureResponse630(h, req).Code != 403 {
					t.Fatal("remote observation allowed")
				}
				req = notifReq621("POST", lockPath, q)
				req.Header.Del("X-HNC-CSRF")
				if featureResponse630(h, req).Code == 200 {
					t.Fatal("missing CSRF accepted")
				}
				lockPost(t, h, strings.TrimSuffix(q, "}")+`,"band":3}`, 400)
				if r.rfReads != 0 {
					t.Fatal("unauthorized observation")
				}
				got := lockPost(t, h, q, 200)
				lockPost(t, h, q, 429)
				if got.RF == nil || got.Slot != slot || got.State != "observed" || got.Token != "" || got.Options != nil ||
					r.rfReads != 1 || r.rfClient != 3-slot || !r.now.Same(r.stock) || len(r.writes) != 0 {
					t.Fatal("wrong RF client, leaked token or unexpected writes")
				}
				if slot == 1 && (!slices.Equal(got.RF.NR, []int{78}) || !slices.Equal(got.RF.LTE, []int{3})) ||
					slot == 2 && (!slices.Equal(got.RF.NR, []int{41}) || got.RF.LTE == nil || len(got.RF.LTE) != 0) {
					t.Fatal("wrong RF result")
				}
				if _, err := os.Stat(c.path()); !os.IsNotExist(err) || c.modem.offer.token != o.Token || !c.modem.offer.expires.Equal(expiry) {
					t.Fatal("observation persisted or altered offer lifetime")
				}
				if state := lockPost(t, h, `{"op":"state"}`, 200); state.RF != nil {
					t.Fatal("observation retained")
				}
				// The observed NR band never constrains a user's independent choice.
				apply := lockPost(t, h, lockBody(o, `"family":"sa","bands":[41]`), 200)
				lockPost(t, h, q, 409)
				if r.rfReads != 1 || len(r.writes) != 1 {
					t.Fatal("trial performed additional observation")
				}
				lockPost(t, h, lockAction(apply, "restore"), 200)
			})
		})
	}
}

func TestRadioRFDenialsAndLateChanges(t *testing.T) {
	for _, condition := range []string{"location", "call", "permission", "peer", "old", "wrong-slot", "system", "guard-after", "changed-after", "bad-data", "changed-policy", "late", "foreign-token"} {
		t.Run(condition, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := testModem(t)
				s := r.server()
				c := s.radioTrial
				h := http.HandlerFunc(s.apiRadioLock)
				backend := "qmi"
				if condition == "system" {
					backend = "android"
				}
				o := probeRig(t, h, 1, backend)
				if o.CanReadRF != (backend == "qmi") {
					t.Fatal("offered RF on wrong route")
				}
				read := false
				switch condition {
				case "location":
					r.rfGuard = "LOCATION_OFF"
				case "permission":
					r.rfGuard = "DENIED"
				case "call":
					r.phone.guard = "CALL"
				case "peer":
					r.phone.ids[1] = strings.Repeat("b", 64)
				case "old":
					time.Sleep(121 * time.Second)
				case "wrong-slot":
					o.Slot = 2
				case "foreign-token":
					o.Token = strings.Repeat("a", 32)
				case "system":
				default:
					read = true
					if condition == "late" {
						time.Sleep(115 * time.Second)
					}
					c.modem.run = func(ctx context.Context, job qmibands.ControlJob) qmibands.ControlResult {
						v := r.run(ctx, job)
						switch condition {
						case "guard-after":
							r.rfGuard = "LOCATION_OFF"
						case "changed-after":
							r.phone.ids[0] = strings.Repeat("c", 64)
						case "bad-data":
							v.RF.NR = []int{200}
						case "changed-policy":
							v.Snapshot.Profiles[1].Mode[0] = 0x10
						case "late":
							time.Sleep(7 * time.Second)
						}
						return v
					}
				}
				got := lockPost(t, h, observeBody(o), 409)
				if got.RF != nil || got.Token != "" || got.State == "observed" || (r.rfReads == 1) != read || len(r.writes) != 0 || c.trial != nil {
					t.Fatal("unguarded RF read or late result")
				}
				if condition == "location" {
					if !strings.Contains(got.Detail, "定位") {
						t.Fatal("location failure not explained")
					}
					lockPost(t, h, reviewBody(o, `"family":"lte","bands":[3]`), 200)
				}
			})
		})
	}
}
