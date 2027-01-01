package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"hnc.io/dpid/capture"
)

// 必须经过真正的 main 和进程退出，直接调用 replayPcap 无法发现退出前遗漏的缓冲区尾部。
func TestReplayCLI(t *testing.T) {
	if os.Getenv("HNC_REPLAY_TEST_CHILD") == "1" {
		os.Args = append([]string{"dpid_replay"}, flag.Args()...)
		main()
		os.Exit(0)
	}
	run := func(files []string, unwritable bool) ([]byte, []byte, int) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"-test.run=^TestReplayCLI$", "--"}, files...)...)
		cmd.Env = append(os.Environ(), "HNC_REPLAY_TEST_CHILD=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if unwritable {
			// 用只读文件作 stdout，触发真实写失败，且不依赖设备节点。
			f, err := os.Open(files[0])
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			cmd.Stdout = f
		}
		if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
			t.Fatal(err)
		}
		return stdout.Bytes(), stderr.Bytes(), cmd.ProcessState.ExitCode()
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var files []string
	for _, f := range replayFiles {
		files = append(files, filepath.Join("..", "..", "testdata", "replay", f))
	}
	for _, n := range []int{1, 0, 20, 21, 41} {
		batch := files
		if n > 0 {
			batch = slices.Repeat(files[:1], n)
		}
		var want []byte
		for _, f := range batch {
			want = append(want, read(f+".expected.jsonl")...)
		}
		out, err, rc := run(batch, false)
		// 开发机没有运行期分包目录时，分类器会单独提示正在使用内置规则。
		if rc != 0 || bytes.Contains(err, []byte("replay:")) || !bytes.Equal(out, want) {
			t.Errorf("%d 个文件，返回码 %d，输出 %d / %d 字节，错误 %s", len(batch), rc, len(out), len(want), err)
		}
		for _, row := range bytes.Split(bytes.TrimSuffix(out, []byte("\n")), []byte("\n")) {
			if !json.Valid(row) {
				t.Errorf("JSON 行无效 %q", row)
			}
		}
	}
	for _, n := range []int{1, 21} {
		if _, err, rc := run(slices.Repeat(files[:1], n), true); rc != 1 || !bytes.Contains(err, []byte("replay:")) {
			t.Errorf("写入失败未上报 %d 个文件，返回码 %d，错误 %s", n, rc, err)
		}
	}
	data := read(files[0])
	// 文件内跨越缓存边界，既能触发 Encode 写失败，又能验证最后一次 Flush。
	large := filepath.Join(t.TempDir(), "large.pcap")
	if err := os.WriteFile(large, append(data[:24:24], bytes.Repeat(data[24:], 41)...), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err, rc := run([]string{large}, false); rc != 0 || !bytes.Equal(out, bytes.Repeat(read(files[0]+".expected.jsonl"), 41)) {
		t.Fatalf("单文件跨界返回码 %d，写入 %d 字节，错误 %s", rc, len(out), err)
	}
	if _, err, rc := run([]string{large}, true); rc != 1 || !bytes.Contains(err, []byte(large)) || !bytes.Contains(err, []byte("输出第")) {
		t.Fatalf("编码失败未定位到记录，返回码 %d，错误 %s", rc, err)
	}

	path := filepath.Join(t.TempDir(), "partial.pcap")
	for _, n := range []int{0, 23, 24, 25, 39, 40, 41, len(data) - 1} {
		if err := os.WriteFile(path, data[:n], 0600); err != nil {
			t.Fatal(err)
		}
		out, err, rc := run([]string{path}, false)
		if n == 24 {
			if rc != 0 || len(out) != 0 || len(err) != 0 {
				t.Errorf("只有全局头应成功，返回码 %d，错误 %s", rc, err)
			}
			continue
		}
		if rc != 1 || !bytes.Contains(err, []byte(path)) {
			t.Errorf("截断 %d 字节，返回码 %d，错误 %s", n, rc, err)
		}
	}
}

// 仅在记录边界结束才算正常。第二条记录截断时仍保留第一条的完整输出。
func TestReplayReadErrors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "replay", replayFiles[0]))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{25, 39, 40, 41, len(data) - 1} {
		rd, err := capture.NewPcapReader(bytes.NewReader(data[:n]))
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if err := replayPcap(rd, json.NewEncoder(&b)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("截断 %d 字节，读取错误 %v", n, err)
		}
		if n == len(data)-1 && (rd.Packets() != 1 || !json.Valid(b.Bytes())) {
			t.Error("未保留完好的首个包")
		}
	}
	bad := bytes.Clone(data)
	binary.LittleEndian.PutUint32(bad[32:36], 1<<26+1)
	rd, err := capture.NewPcapReader(bytes.NewReader(bad))
	if err != nil {
		t.Fatal(err)
	}
	if err := replayPcap(rd, json.NewEncoder(io.Discard)); err == nil || errors.Is(err, io.EOF) {
		t.Fatal("异常记录长度被当作正常文件结尾")
	}
}
