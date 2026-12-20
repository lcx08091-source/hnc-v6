package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"hnc.io/dpid/notify"
)

// The middleware has already read the body. Losing the client or beginning
// shutdown before dispatch must not replace a receipt or charge the cooldown.
func TestNotificationsCancelBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"cancel", "drain"} {
		t.Run(mode, func(t *testing.T) {
			s := notifServer621(t)
			var calls int
			s.notificationTestSend = func(context.Context, string, string, string, string) notify.Result {
				calls++
				return notify.Result{Status: "unconfirmed", Via: "root"}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := notifReq621("POST", notificationURL+"/test", "{}").WithContext(ctx)
			w := httptest.NewRecorder()
			want := http.StatusRequestTimeout
			if mode == "cancel" {
				cancel()
			} else {
				s.beginShutdown()
				want = http.StatusServiceUnavailable
			}
			s.testNotifications(w, r)
			if calls != 0 || w.Code != want || !s.notificationTestAt.IsZero() || notify.Last(s.hncDir) != nil {
				t.Fatalf("status=%d, deliveries=%d, cooldown=%v, last=%+v", w.Code, calls, s.notificationTestAt, notify.Last(s.hncDir))
			}
		})
	}
}
