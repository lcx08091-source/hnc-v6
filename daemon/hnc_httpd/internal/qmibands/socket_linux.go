//go:build linux && (amd64 || arm64 || arm)

package qmibands

import (
	"context"
	"syscall"
	"time"
	"unsafe"
)

// Linux UAPI include/uapi/linux/qrtr.h. The Go syscall package has no
// sockaddr_qrtr; use the kernel ABI directly only on the supported targets.
// Android also matches the linux build constraint.
const afQIPCRTR = 42

type rawAddress struct {
	Family uint16
	_      uint16
	Node   uint32
	Port   uint32
}

const addressLen = uint32(unsafe.Sizeof(rawAddress{}))

type socket struct {
	fd   int
	node uint32
}

func openTransport() (transport, error) {
	fd, err := syscall.Socket(afQIPCRTR, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// Request nonblocking sends and poll cancellation even if
	// a particular modem never responds. This timer is per receive only.
	tv := syscall.NsecToTimeval((80 * time.Millisecond).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	var us rawAddress
	n := addressLen
	_, _, errno := syscall.Syscall(syscall.SYS_GETSOCKNAME, uintptr(fd),
		uintptr(unsafe.Pointer(&us)), uintptr(unsafe.Pointer(&n)))
	if errno != 0 {
		syscall.Close(fd)
		return nil, errno
	}
	if n != addressLen || us.Family != afQIPCRTR || us.Node == ^uint32(0) {
		syscall.Close(fd)
		return nil, errMalformed
	}
	return &socket{fd, us.Node}, nil
}

func (s *socket) localNode() uint32 { return s.node }
func (s *socket) close()            { syscall.Close(s.fd) }

func (s *socket) send(peer endpoint, data []byte) error {
	if len(data) == 0 || len(data) > maxDatagram {
		return errMalformed
	}
	addr := rawAddress{Family: afQIPCRTR, Node: peer.node, Port: peer.port}
	n, _, errno := syscall.Syscall6(syscall.SYS_SENDTO, uintptr(s.fd), uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)), syscall.MSG_DONTWAIT, uintptr(unsafe.Pointer(&addr)), uintptr(addressLen))
	if errno != 0 {
		return errno
	}
	if n != uintptr(len(data)) {
		return errMalformed
	}
	return nil
}

func (s *socket) receive(ctx context.Context) (endpoint, []byte, error) {
	// QRTR may truncate to the supplied buffer and discard the remainder.
	// One sentinel byte lets us reject oversized packets without parsing.
	b := make([]byte, maxDatagram+1)
	for {
		if err := ctx.Err(); err != nil {
			return endpoint{}, nil, err
		}
		var peer rawAddress
		length := addressLen
		n, _, errno := syscall.Syscall6(syscall.SYS_RECVFROM, uintptr(s.fd), uintptr(unsafe.Pointer(&b[0])),
			uintptr(len(b)), 0, uintptr(unsafe.Pointer(&peer)), uintptr(unsafe.Pointer(&length)))
		if errno == syscall.EAGAIN || errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return endpoint{}, nil, errno
		}
		if length != addressLen || peer.Family != afQIPCRTR || n == 0 || n > maxDatagram {
			return endpoint{}, nil, errMalformed
		}
		return endpoint{peer.Node, peer.Port}, b[:n], nil
	}
}
