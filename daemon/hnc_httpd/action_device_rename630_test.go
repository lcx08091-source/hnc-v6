package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// 旧版备份允许大写 MAC。清除和改名都必须找到原记录，重复操作也应得到相同结果。
func TestDeviceRenameLegacyKeys630(t *testing.T) {
	const other = "02:11:22:33:44:55"
	for _, name := range []string{"", "家用平板"} {
		t.Run("名称="+name, func(t *testing.T) {
			dir := t.TempDir()
			s := newServer(dir)
			mmWrite(t, dir, deviceNamesRelPath, map[string]string{strings.ToUpper(mmOld): "旧名称", other: "客厅 / TV"})
			for i := 0; i < 2; i++ {
				status, resp := hnc01PostAction(t, s, "device_rename", map[string]string{"mac": mmOld, "name": name})
				if status != http.StatusOK || !resp.OK {
					t.Fatal(status, resp)
				}
				got := mmRead(t, dir, deviceNamesRelPath)
				if got[other] != "客厅 / TV" || (name == "" && len(got) != 1) || (name != "" && (len(got) != 2 || got[mmOld] != name)) {
					t.Fatalf("备注与请求不一致 %v", got)
				}
			}
		})
	}
}

// 不能在读到冲突或格式异常时将其他备注覆盖。旧版空文件仍可首次写入。
func TestDeviceRenameInvalidFile630(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, deviceNamesRelPath)
	s := newServer(dir)
	params := map[string]string{"mac": mmNew, "name": "新名称"}
	for _, raw := range []string{
		`null`, `{"00:1a:11:22:33:44":null}`,
		`{"00:1a:11:22:33:44":"甲","00:1A:11:22:33:44":"乙"}`,
		`{"00:1a:11:22:33:44":"甲","00:1a:11:22:33:44":"乙"}`,
	} {
		mmWrite(t, dir, deviceNamesRelPath, raw)
		status, resp := hnc01PostAction(t, s, "device_rename", params)
		if status != http.StatusInternalServerError || resp.OK || resp.Error != "read failed" || filterRead(t, path) != raw {
			t.Errorf("未保留异常文件 %q %d %+v", raw, status, resp)
		}
	}
	mmWrite(t, dir, deviceNamesRelPath, "")
	if status, resp := hnc01PostAction(t, s, "device_rename", params); status != http.StatusOK || !resp.OK || mmRead(t, dir, deviceNamesRelPath)[mmNew] != "新名称" {
		t.Fatal(status, resp)
	}
}

func TestDeviceMergeLegacyNames630(t *testing.T) {
	dir, s, ops := mmFixture(t)
	other := "02:11:22:33:44:55"
	mmWrite(t, dir, deviceNamesRelPath, map[string]string{strings.ToUpper(mmOld): "旧名称", strings.ToUpper(mmNew): "平板", other: "电视"})
	if r := merge620(s); r.OK || r.Error != "conflict" || !strings.Contains(r.Detail, "名称") || len(ops.calls) != 0 {
		t.Fatalf("未在合并前识别名称冲突 %+v", r)
	}
	if r := dispatchAction(s, "device_merge", map[string]string{"from_mac": mmOld, "to_mac": mmNew, "force": "true"}, false); !r.OK {
		t.Fatal(r)
	}
	if n := mmRead(t, dir, deviceNamesRelPath); len(n) != 2 || n[mmNew] != "旧名称" || n[other] != "电视" {
		t.Fatal(n)
	}
	if r := unmerge620(s, mmNew); !r.OK {
		t.Fatal(r)
	}
	if n := mmRead(t, dir, deviceNamesRelPath); len(n) != 3 || n[mmOld] != "旧名称" || n[mmNew] != "平板" || n[other] != "电视" {
		t.Fatal(n)
	}
}
