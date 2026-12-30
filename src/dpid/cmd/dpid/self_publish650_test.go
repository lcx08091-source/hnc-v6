package main

import (
	"testing"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/output"
)

func TestSelfPublishDue650(t *testing.T) {
	now := time.Now()
	for _, s := range []activity.Snapshot{
		{WebUI: true}, {OK: true}, {OK: true, WebUI: true, Quiet: true},
		{OK: true, Hotspot: true, Clients: 1},
	} {
		if selfPublishDue(s, time.Time{}, now) {
			t.Errorf("活动状态无效、后台或静默时不应补发 %+v", s)
		}
	}
	for _, s := range []activity.Snapshot{
		{OK: true, WebUI: true, Level: activity.LevelHotspotOff},
		{OK: true, WebUI: true, Hotspot: true, Level: activity.LevelNoClients},
		{OK: true, WebUI: true, Hotspot: true, Clients: 1, Level: activity.LevelActive},
	} {
		if !selfPublishDue(s, time.Time{}, now) || !selfPublishDue(s, now.Add(-output.SelfAttribInterval), now) ||
			selfPublishDue(s, now.Add(-time.Second), now) || selfPublishDue(s, now.Add(time.Second), now) {
			t.Errorf("前台发布频率错误 %+v", s)
		}
	}
}
