//go:build hnc_kernel_vm && linux && amd64

package qmibands

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// The real kernel nameserver and AF_QIPCRTR sockets run in an offline
// disposable guest. Only the two simulated modem endpoints are remapped to a
// virtual remote node; production must reject an unmodified local endpoint.
const guestModem uint32 = 77

type guestLink struct{ transport }

func (g guestLink) send(dst endpoint, p []byte) error {
	if dst.node == guestModem && dst.port != controlPort {
		dst.node = g.localNode()
	}
	if dst.node != g.localNode() {
		return errors.New("non-guest destination")
	}
	return g.transport.send(dst, p)
}

func (g guestLink) receive(ctx context.Context) (endpoint, []byte, error) {
	src, b, err := g.transport.receive(ctx)
	if err == nil && src.node == g.localNode() {
		if src.port != controlPort {
			src.node = guestModem
		} else if len(b) == 20 && binary.LittleEndian.Uint32(b) == newServer &&
			binary.LittleEndian.Uint32(b[12:]) == g.localNode() && binary.LittleEndian.Uint32(b[16:]) != 0 {
			binary.LittleEndian.PutUint32(b[12:], guestModem)
		}
	}
	return src, b, err
}

func guestOpen() (transport, error) {
	s, err := openTransport()
	if err != nil {
		return nil, err
	}
	return guestLink{s}, nil
}

func guestServer(t *testing.T, registration string) transport {
	t.Helper()
	s, err := openTransport()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	if err = s.send(endpoint{s.localNode(), controlPort}, wire(registration)); err != nil {
		t.Fatal(err)
	}
	return s
}

func guestServe(ctx context.Context, s transport, request, response string, count int, done chan<- error) {
	for count > 0 {
		src, b, err := s.receive(ctx)
		if err != nil {
			done <- fmt.Errorf("server %s: %w", request, err)
			return
		}
		if src.port == controlPort && len(b) == 20 && binary.LittleEndian.Uint32(b) == 6 {
			continue // local kernel DEL_CLIENT notifications
		}
		id, ok := matchGET(b, request)
		if src.node != s.localNode() || src.port >= controlPort || !ok {
			done <- fmt.Errorf("unexpected request %x from %v for %s", b, src, request)
			return
		}
		if err = s.send(src, replyWithID(response, id)); err != nil {
			done <- fmt.Errorf("server %s: %w", request, err)
			return
		}
		count--
	}
	done <- nil
}

func TestQRTRKernelGuest(t *testing.T) {
	cmdline, _ := os.ReadFile("/proc/cmdline")
	mode, _ := os.ReadFile("/mode")
	nics, err := os.ReadDir("/sys/class/net")
	if os.Getenv("HNC_QRTR_GUEST") != "1" || !slices.Contains(strings.Fields(string(cmdline)), "hnc_tc_lab=1") ||
		strings.TrimSpace(string(mode)) != "modem" || err != nil || len(nics) != 1 || nics[0].Name() != "lo" {
		t.Skip("offline QRTR guest only")
	}
	if r := Inspect(t.Context()); r.Hardware != Missing {
		t.Fatalf("guest not empty: %+v", r)
	}
	dmsSrv := guestServer(t, "0400000002000000010000000000000000000000")
	nasSrv := guestServer(t, "0400000003000000010000000000000000000000")
	if r := Inspect(t.Context()); r.Hardware != Ambiguous {
		t.Fatalf("accepted local endpoint %+v", r)
	}
	fdCount := func() int {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(fds)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	start := fdCount()
	done := make(chan error, 2)
	const queries = 32
	go guestServe(ctx, dmsSrv, "00010045000000", dmsOK, queries, done)
	go guestServe(ctx, nasSrv, "00010034000000", nasOK, queries, done)
	for i := 0; i < queries; i++ {
		r := inspect(ctx, guestOpen)
		if r.Hardware != Observed || !slices.Equal(r.LTE, []int{1, 66}) || !slices.Equal(r.NR, []int{78, 257}) ||
			r.Policy != Observed || !r.LTEPolicy || r.NSAPolicy || r.SAPolicy {
			cancel()
			t.Fatalf("exchange %d: %+v, simulated servers: %v and %v", i, r, <-done, <-done)
		}
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	// Replay the exact expected datagrams. No Cell Location request is
	// permitted in the default path, and each bound client gets a fresh socket.
	var frames [3]MappingFrame
	var original MappingSample
	for _, stage := range []string{"policy", "radio", "initial", "temporary", "restored"} {
		radio := stage != "policy"
		sockets := dualScripts(t, radio)
		paired := stage != "policy" && stage != "radio"
		if paired {
			// In the synthetic trial the primary NAS client follows Android slot
			// two. Its LTE-only reply omits disabled NR masks. Never send a setter.
			sockets[4].recvQ[6].data = reply(t, "d700", "10010000").recvQ[2].data
			if stage == "temporary" {
				lte := make([]byte, 32)
				lte[0], lte[8] = 1, 2
				sockets[3].recvQ[3].data = reply(t, "3400", "1102001000"+tlv(0x23, lte)).recvQ[2].data
				sockets[3].recvQ[4].data = sockets[4].recvQ[4].data
			}
		}
		go guestServe(ctx, dmsSrv, "00010045000000", dmsOK, 1, done)
		go func() {
			ack := make(chan error, 1)
			for _, q := range sockets[1:] {
				for i, d := range q.sendQ[1:] {
					guestServe(ctx, nasSrv, d.data, q.recvQ[i+2].data, 1, ack)
					if err := <-ack; err != nil {
						done <- err
						return
					}
				}
			}
			done <- nil
		}()
		if paired {
			at := time.Now()
			sample, ok := sampleMapping(ctx, guestOpen)
			if !ok {
				t.Fatalf("%s sample missing", stage)
			}
			active := MappingRAT{"lte_nr", "nr"}
			index := 0
			switch stage {
			case "initial":
				original = sample
			case "temporary":
				active = MappingRAT{"lte", "lte"}
				index = 1
				if sample.Complete() {
					t.Fatal("incomplete NR evidence")
				}
			case "restored":
				index = 2
				if !original.SamePolicy(sample) {
					t.Fatal("restored metadata mismatch")
				}
			}
			frames[index] = MappingFrame{At: at, ActiveSlot: 2, Binding: "fixture", Slots: [2]MappingRAT{{"lte_nr", "lte"}, active}, Clients: sample.Clients}
		} else {
			dual := inspectDual(ctx, guestOpen, radio)
			checkDual(t, dual, radio)
		}
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("read-only bound client replay verified stage=%s", stage)
	}
	if InferPrimarySlot(frames, true, time.Now()) != 2 {
		t.Fatal("wrong paired slot")
	}
	t.Log("verified reversed mapping and complete original policy after LTE-only transition")
	t0 := time.Now()
	if r := inspect(ctx, guestOpen); r.Hardware != Timeout || time.Since(t0) > 4*time.Second {
		t.Fatalf("no deadline with silent peer: %+v after %v", r, time.Since(t0))
	}
	if n := fdCount(); n != start {
		t.Fatalf("open files %d -> %d", start, n)
	}
	t.Logf("QRTR_GUEST_OK calls=%d fd=%d silent=%v", queries, start, time.Since(t0))
}
