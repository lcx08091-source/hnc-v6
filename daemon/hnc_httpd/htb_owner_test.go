package main

import (
	"path/filepath"
	"testing"
)

func TestHTBRootNeedsMatchingGenerationAndParent(t *testing.T) {
	d := setupNativeTierTestEnv(t, "wlan2")
	const root = uint32(0xffffffff)
	add := func(name, value string) { writeFileT(t, filepath.Join(d, "run", name), value+"\n") }
	add("tc_ifindex_wlan2", "11")
	add("tc_class_owned_wlan2.11.5", "5")
	if matchesHTBMarker(d, "wlan2", 11, root) {
		t.Fatal("不能把共享队列上的自有子类当成整棵树")
	}
	add("tc_root_owned_wlan2", "wlan2")
	if !matchesHTBMarker(d, "wlan2", 11, root) || matchesHTBMarker(d, "wlan2", 12, root) || matchesHTBMarker(d, "wlan2", 11, 1) {
		t.Fatal("同名重建或父节点不同")
	}
	add("tc_mq_child_wlan2", "wlan2 parent=0:1")
	if !matchesHTBMarker(d, "wlan2", 11, 1) || matchesHTBMarker(d, "wlan2", 11, 2) {
		t.Fatal("mq 子队列匹配错误")
	}
	add("tc_ifb_owned_ifb0", "15")
	if matchesHTBMarker(d, "ifb0", 15, root) {
		t.Fatal("创建设备不等于拥有队列")
	}
	add("tc_ifb_root_ifb0", "15")
	if !matchesHTBMarker(d, "ifb0", 15, root) || matchesHTBMarker(d, "ifb0", 16, root) {
		t.Fatal("IFB 重建后不能复用旧标记")
	}
}
