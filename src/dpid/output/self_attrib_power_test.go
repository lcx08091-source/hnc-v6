package output

import "testing"

func TestSelfBytesStopResetsDelta(t *testing.T) {
	a := NewSelfAttribAggregator("")
	a.appsByUID[10123] = &SelfApp{}
	sample := func(n uint64) uint64 {
		a.RecordBytes(map[int]ByteSample{10123: {RxBytes: n}}, "ebpf", 123)
		return a.Snapshot().AppsByUID["10123"].RxBytesDelta
	}
	a.SetEnabled(true, "")
	if sample(10) != 0 || sample(50) != 40 {
		t.Fatal("连续采集差分错误")
	}
	a.SetEnabled(false, "")
	if sample(500) != 0 || a.Snapshot().AppsByUID["10123"].ByteSamplerUpdatedAt != 0 {
		t.Fatal("停用后不能接受迟到数据")
	}
	a.SetEnabled(true, "")
	if sample(700) != 0 || sample(780) != 80 {
		t.Fatal("重新启用后不应计入停用期间的流量")
	}
}
