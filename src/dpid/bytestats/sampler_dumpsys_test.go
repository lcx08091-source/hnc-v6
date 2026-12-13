package bytestats

import (
	"strings"
	"testing"
)

func TestNetstatsTagAndBound(t *testing.T) {
	data := "ident=[{}] uid=12345 set=DEFAULT tag=0x0\nst=1 rb=10 rp=1 tb=11 tp=2\nident=[{}] uid=12345 set=DEFAULT tag=0x23\nst=1 rb=9 rp=1 tb=10 tp=2\nident=[{}] uid=12345 set=FOREGROUND tag=0\nst=1 rb=1 rp=1 tb=3 tp=2\n"
	out, err := parseNetstats(strings.NewReader(data))
	if err != nil || out[12345].RxBytes != 11 || out[12345].TxBytes != 14 {
		t.Fatalf("tag 重复累计 %+v %v", out, err)
	}
	if out, err := parseNetstats(strings.NewReader(data + strings.Repeat("x", 1<<20))); err == nil || out != nil {
		t.Fatalf("不能采用截断数据 %+v %v", out, err)
	}
}
