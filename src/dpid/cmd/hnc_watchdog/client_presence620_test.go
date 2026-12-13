package main

import (
	"reflect"
	"sort"
	"testing"
)

func TestOnlineMinutes620SamePresence(t *testing.T) {
	rows := []byte(`{
        "aa:bb:cc:dd:ee:01":{"last_seen":1799999999,"online":false},
        "aa:bb:cc:dd:ee:02":{"last_seen":1799999910},
        "aa:bb:cc:dd:ee:03":{"last_seen":1800000006},
        "aa:bb:cc:dd:ee:04":{"last_seen":"invalid","online":true},
        "AA:BB:CC:DD:EE:05":{"online":true},
        "aa:bb:cc:dd:ee:05":{"online":true},
        "aa:bb:cc:dd:ee:06":{"status":"blocked","online":true},
        "aa:bb:cc:dd:ee:07":{"online":"false","last_seen":1799999998},
        "aa:bb:cc:dd:ee:08":{"last_seen":1800000005},
        "aaaaaaaaaaaaaaaaa":{"online":true}
    }`)
	got := onlineMACs(rows, 1800000000)
	sort.Strings(got)
	want := []string{"aa:bb:cc:dd:ee:02", "aa:bb:cc:dd:ee:05", "aa:bb:cc:dd:ee:08"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("时长采样错误 %v，期望 %v", got, want)
	}
}
