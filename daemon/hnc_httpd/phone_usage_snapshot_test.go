package main

import "testing"

// 采样器在锁内取出日账副本后即释放锁，持久化和对账必须能安全读取旧快照。
func TestPhoneSnapshotPendingSIMIsolation(t *testing.T) {
	d := newPuDay("20260901")
	h := &puHour{Pending: &puPendingCell{From: 100, Until: 105, Bytes: 140}, Cell: [2]uint64{120, 20}}
	d.Hours["0"] = h
	d.Cell["0|"+puUnknownSIM] = h.Cell
	snap := d.clone()
	h.Pending.Until = 109
	h.Pending.Bytes += 80
	h.Cell[0] += 80
	if got := snap.Hours["0"]; got.Pending.Bytes != 140 || got.Pending.Until != 105 || got.Cell[0] != 120 {
		t.Fatalf("待确认量与已冻结的小时账不同代: %#v / %v", got.Pending, got.Cell)
	}
	snap.Hours["0"].Pending.From++
	if h.Pending.From != 100 {
		t.Fatal("只读快照反写了采样器的待确认起点")
	}
}
