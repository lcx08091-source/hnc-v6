// Package qmibands reads modem band information on explicit local request.
//
// The wire layout follows Linux include/linux/soc/qcom/qmi.h and the public
// libqmi DMS Get Band Capabilities and NAS Get System Selection Preference
// message definitions. There is no generic command or setting interface.
package qmibands

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"syscall"
	"time"
)

type State string

const (
	Observed    State = "observed"
	Missing     State = "missing"
	Denied      State = "denied"
	Busy        State = "busy"
	Timeout     State = "timeout"
	Ambiguous   State = "ambiguous"
	Invalid     State = "invalid"
	Unavailable State = "unavailable"
)

// Report does not contain network identifiers, modem addresses, or the raw
// selection policy. NAS replies refer to an unbound client, not a SIM slot.
// Presence only means that a recognized, nonempty bitmap was returned.
type Report struct {
	Hardware  State `json:"hardware"`
	LTE       []int `json:"lte"`
	NR        []int `json:"nr"`
	Policy    State `json:"policy"`
	LTEPolicy bool  `json:"lte_policy"`
	SAPolicy  bool  `json:"sa_policy"`
	NSAPolicy bool  `json:"nsa_policy"`
}

const (
	dms         uint32 = 2
	nas         uint32 = 3
	getBands    uint16 = 0x45
	getPolicy   uint16 = 0x34
	getMessages uint16 = 0x1e
	bindNAS     uint16 = 0x45
	getCells    uint16 = 0x43
	getLTELock  uint16 = 0xd7
	getNRLock   uint16 = 0x10f
	maxDatagram        = 8192
)

var (
	errMissing   = errors.New("service not advertised")
	errAmbiguous = errors.New("no unique modem service")
	errMalformed = errors.New("incomplete modem response")
	errRejected  = errors.New("request not accepted")
	errBusy      = errors.New("modem client unavailable")
)

func state(err error) State {
	switch {
	case err == nil:
		return Observed
	case errors.Is(err, context.DeadlineExceeded):
		return Timeout
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return Denied
	case errors.Is(err, syscall.EAFNOSUPPORT), errors.Is(err, syscall.EPROTONOSUPPORT),
		errors.Is(err, errMissing):
		return Missing
	case errors.Is(err, errAmbiguous):
		return Ambiguous
	case errors.Is(err, errMalformed):
		return Invalid
	case errors.Is(err, errBusy):
		return Busy
	default:
		return Unavailable
	}
}

type endpoint struct{ node, port uint32 }

type transport interface {
	localNode() uint32
	send(endpoint, []byte) error
	receive(context.Context) (endpoint, []byte, error)
	close()
}

// Inspect is intended for a short-lived helper. Some QRTR drivers wait on
// shared transmit flow control even for MSG_DONTWAIT. The caller must impose
// an independent process deadline and reap the helper on cancellation.
func Inspect(ctx context.Context) Report {
	return inspect(ctx, openTransport)
}

func inspect(ctx context.Context, open func() (transport, error)) Report {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	r := Report{Hardware: Unavailable, Policy: Unavailable}
	dmsTLVs, dmsPeer, err := readService(ctx, open, dms, endpoint{})
	if err == nil {
		r.LTE, r.NR, err = readHardware(dmsTLVs)
	}
	r.Hardware = state(err)
	if err != nil {
		return r
	}
	nasTLVs, _, err := readService(ctx, open, nas, dmsPeer)
	if err == nil {
		r.LTEPolicy, r.SAPolicy, r.NSAPolicy, err = readPolicy(nasTLVs)
	}
	r.Policy = state(err)
	return r
}

const (
	controlPort       uint32 = 0xfffffffe
	controlPortV2     uint32 = 0xfffe
	controlPortLegacy uint32 = 0xffff
	newServer         uint32 = 4
	newLookup         uint32 = 10
)

// A local QRTR address can be reused after a timed-out helper exits. A
// fresh nonzero transaction ID reduces the chance of accepting a late reply
// to the same GET from the same service on a subsequent request.
func newTransaction() uint16 {
	var b [2]byte
	for {
		rand.Read(b[:])
		if id := binary.LittleEndian.Uint16(b[:]); id != 0 {
			return id
		}
	}
}

// The kernel receive timeout can extend beyond the request deadline. Check
// again before interpreting even an empty lookup or a service removal.
func receive(ctx context.Context, conn transport) (endpoint, []byte, error) {
	addr, b, err := conn.receive(ctx)
	if stopped := ctx.Err(); stopped != nil {
		return endpoint{}, nil, stopped
	}
	return addr, b, err
}

// One socket per service, closed before the next lookup. The service must
// be unique, remote, and (for NAS) on the same node but a distinct port.
// Linux QRTR replaces a service registered at an occupied node and port.
func readService(ctx context.Context, open func() (transport, error), service uint32, dmsPeer endpoint) (map[byte][]byte, endpoint, error) {
	if service == dms {
		return readGET(ctx, open, dms, getBands, endpoint{}, endpoint{})
	}
	return readGET(ctx, open, service, getPolicy, dmsPeer, endpoint{})
}

// This path only accepts empty GETs. In particular,
// neither a supported-message bit nor any user input becomes a command.
func readGET(ctx context.Context, open func() (transport, error), service uint32, msg uint16, dmsPeer, nasPeer endpoint) (map[byte][]byte, endpoint, error) {
	if err := ctx.Err(); err != nil {
		return nil, endpoint{}, err
	}
	if service == nas && dmsPeer.port != 0 {
		switch msg {
		case getPolicy, getMessages:
		default:
			return nil, endpoint{}, errMalformed
		}
	} else if service != dms || msg != getBands {
		return nil, endpoint{}, errMalformed
	}
	conn, err := open()
	if err != nil {
		return nil, endpoint{}, err
	}
	defer conn.close()
	peer, err := discover(ctx, conn, service, dmsPeer, nasPeer)
	if err != nil {
		return nil, endpoint{}, err
	}
	values, err := exchange(ctx, conn, peer, service, msg, -1)
	return values, peer, err
}
func discover(ctx context.Context, conn transport, service uint32, dmsPeer, nasPeer endpoint) (endpoint, error) {
	ns := endpoint{conn.localNode(), controlPort}
	var lookup [20]byte
	binary.LittleEndian.PutUint32(lookup[:], newLookup)
	binary.LittleEndian.PutUint32(lookup[4:], service)
	if err := ctx.Err(); err != nil {
		return endpoint{}, err
	}
	if err := conn.send(ns, lookup[:]); err != nil {
		return endpoint{}, err
	}
	var target endpoint
	for {
		addr, b, err := receive(ctx, conn)
		if err != nil {
			return endpoint{}, err
		}
		if addr != ns || len(b) != 20 || binary.LittleEndian.Uint32(b) != newServer {
			return endpoint{}, errMalformed
		}
		id := binary.LittleEndian.Uint32(b[4:])
		instance := binary.LittleEndian.Uint32(b[8:])
		srv := endpoint{binary.LittleEndian.Uint32(b[12:]), binary.LittleEndian.Uint32(b[16:])}
		if id == 0 && instance == 0 && srv == (endpoint{}) {
			break
		}
		if id != service || srv.node == ^uint32(0) || srv.port == 0 || srv.port >= controlPort ||
			srv.port == controlPortV2 || srv.port == controlPortLegacy {
			return endpoint{}, errMalformed
		}
		if srv.node == ns.node || target.port != 0 || service == nas && (srv.node != dmsPeer.node || srv == dmsPeer) {
			return endpoint{}, errAmbiguous
		}
		target = srv
	}
	if target.port == 0 {
		return endpoint{}, errMissing
	}
	if service == nas && nasPeer.port != 0 && nasPeer != target {
		return endpoint{}, errAmbiguous
	}
	return target, nil
}

// Fixed GETs and a client-local subscription association only. No NAS SET.
func exchange(ctx context.Context, conn transport, target endpoint, service uint32, msg uint16, sub int) (map[byte][]byte, error) {
	var req []byte
	switch {
	case service == nas && msg == bindNAS && (sub == 0 || sub == 1):
		req = []byte{0, 0, 0, 0, 0, 4, 0, 1, 1, 0, byte(sub)}
	case service == nas && sub == -1 && (msg == getPolicy || msg == getMessages || msg == getCells || msg == getLTELock || msg == getNRLock),
		service == dms && sub == -1 && msg == getBands:
		req = make([]byte, 7)
	default:
		return nil, errMalformed
	}
	transaction := newTransaction()
	binary.LittleEndian.PutUint16(req[1:], transaction)
	binary.LittleEndian.PutUint16(req[3:], msg)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := conn.send(target, req); err != nil {
		return nil, err
	}
	addr, data, err := receive(ctx, conn)
	if err != nil {
		return nil, err
	}
	if addr != target {
		return nil, errMalformed
	}
	return response(data, msg, transaction)
}

func response(b []byte, msg, transaction uint16) (map[byte][]byte, error) {
	return decodeReply71(b, msg, transaction, nil)
}

// Only a validated negative response to this transaction can prove
// refusal. A transport error, or contradictory fields, cannot.
func decodeReply71(b []byte, msg, transaction uint16, rejected *bool) (map[byte][]byte, error) {
	if rejected != nil {
		*rejected = false
	}
	if len(b) < 7 || len(b) > maxDatagram || b[0] != 2 ||
		transaction == 0 || binary.LittleEndian.Uint16(b[1:]) != transaction ||
		binary.LittleEndian.Uint16(b[3:]) != msg || int(binary.LittleEndian.Uint16(b[5:])) != len(b)-7 {
		return nil, errMalformed
	}
	tlvs := make(map[byte][]byte)
	for b = b[7:]; len(b) > 0; {
		if len(b) < 3 {
			return nil, errMalformed
		}
		id, n := b[0], int(binary.LittleEndian.Uint16(b[1:]))
		if _, seen := tlvs[id]; seen || n > len(b)-3 {
			return nil, errMalformed
		}
		tlvs[id] = b[3 : 3+n]
		b = b[3+n:]
	}
	result := tlvs[2]
	if len(result) != 4 {
		return nil, errMalformed
	}
	status, code := binary.LittleEndian.Uint16(result), binary.LittleEndian.Uint16(result[2:])
	if status != 0 || code != 0 {
		if rejected != nil {
			if status != 1 || code == 0 || len(tlvs) != 1 {
				return nil, errMalformed
			}
			*rejected = true
		}
		if status == 1 && code == 5 {
			return nil, errBusy
		}
		if status == 1 && code == 82 {
			return nil, syscall.EACCES
		}
		return nil, errRejected
	}
	return tlvs, nil
}

// A DMS array is a count followed by uint16 band numbers. Unlike NAS
// preferences these values are not a bitmap. Keep overlapping bands distinct.
func bandList(b []byte, limit int) ([]int, bool) {
	if b == nil {
		return nil, true
	}
	if len(b) < 2 {
		return nil, false
	}
	n := int(binary.LittleEndian.Uint16(b))
	if n > limit || len(b) != 2+n*2 {
		return nil, false
	}
	result := make([]int, n)
	for i := range n {
		band := int(binary.LittleEndian.Uint16(b[2+i*2:]))
		if band < 1 || band > limit {
			return nil, false
		}
		result[i] = band
	}
	slices.Sort(result)
	if len(slices.Compact(result)) != len(result) {
		return nil, false
	}
	return result, true
}

func readHardware(tlvs map[byte][]byte) ([]int, []int, error) {
	lte, okLTE := bandList(tlvs[0x12], 256)
	nr, okNR := bandList(tlvs[0x13], 512)
	if !okLTE || !okNR {
		return nil, nil, errMalformed
	}
	// A legacy 64-bit field cannot describe B66 or above. Prefer an
	// explicit extended list when present, never union incompatible sources.
	if legacy, ok := tlvs[0x10]; ok {
		if len(legacy) != 8 {
			return nil, nil, errMalformed
		}
		if _, extended := tlvs[0x12]; !extended {
			// DMS legacy mask, per QmiDmsLteBandCapability (libqmi).
			// Undocumented bits are not evidence of a usable band.
			for i := range 43 {
				band := i + 1
				switch band {
				case 15, 16, 22, 23:
					continue
				}
				if legacy[i/8]&(1<<(i%8)) != 0 {
					lte = append(lte, band)
				}
			}
		}
	}
	if len(lte)+len(nr) == 0 {
		return nil, nil, errMissing
	}
	return lte, nr, nil
}

func readPolicy(tlvs map[byte][]byte) (bool, bool, bool, error) {
	var have [4]bool
	for i, entry := range []struct {
		tag  byte
		size int
	}{{0x15, 8}, {0x23, 32}, {0x2c, 64}, {0x2d, 64}} {
		if mask, exists := tlvs[entry.tag]; exists {
			if len(mask) != entry.size {
				return false, false, false, errMalformed
			}
			for _, b := range mask {
				have[i] = have[i] || b != 0
			}
		}
	}
	lte := have[0]
	if _, ext := tlvs[0x23]; ext {
		lte = have[1]
	}
	if !lte && !have[2] && !have[3] {
		return false, false, false, errMissing
	}
	return lte, have[2], have[3], nil
}
