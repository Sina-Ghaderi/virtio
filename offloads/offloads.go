package offloads

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/sina-ghaderi/virtio/net"
	"golang.org/x/sys/unix"
)

const tcpOffloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
const udpOffloads = unix.TUN_F_USO4 | unix.TUN_F_USO6

type offloads struct {
	device *os.File
	gso    *virtioGso
	gro    *virtioGro
}

func (p *offloads) Read(b []byte) (int, error)  { return p.gso.recv(p.device, b) }
func (p *offloads) Write(b []byte) (int, error) { return p.gro.send(p.device, b) }

func (p *offloads) Close() error {
	return p.device.Close()
}

func NewOffloads(device *os.File) (io.ReadWriteCloser, error) {

	if err := setNetHdrSize(device); err != nil {
		return nil, fmt.Errorf("set virtio nethdr size: %w", err)
	}

	udpEnabled, err := setOffloads(device)
	if err != nil {
		return nil, fmt.Errorf("set offloads: %w", err)
	}

	offloads := new(offloads)
	offloads.device = device
	offloads.gro = newVirtioGro(udpEnabled)
	offloads.gso = newVirtioGso()
	return offloads, nil
}

func setOffloads(file *os.File) (bool, error) {

	sysconn, err := file.SyscallConn()
	if err != nil {
		return false, err
	}

	var opErr error
	var ifreq unix.Ifreq
	var udpEnable bool
	var req uint

	err = sysconn.Control(func(fd uintptr) {
		req = unix.TUNGETIFF
		opErr = unix.IoctlIfreq(int(fd), req, &ifreq)
		if opErr != nil {
			return
		}

		flags := ifreq.Uint16()
		if flags&unix.IFF_VNET_HDR == 0 {
			err = errors.New("device is not set with virtio nethdr")
			return
		}

		req = unix.TUNSETOFFLOAD
		opErr = unix.IoctlSetInt(int(fd), req, tcpOffloads)
		if opErr != nil {
			return
		}

		udpErr := unix.IoctlSetInt(int(fd), req, tcpOffloads|udpOffloads)
		udpEnable = udpErr == nil
	})

	if err != nil {
		return false, err
	}

	if opErr != nil {
		return false, opErr
	}

	return udpEnable, nil
}

func setNetHdrSize(file *os.File) error {

	sysconn, err := file.SyscallConn()
	if err != nil {
		return err
	}

	var opErr error
	var req uint
	err = sysconn.Control(func(fd uintptr) {
		req = unix.TUNSETVNETHDRSZ
		opErr = unix.IoctlSetPointerInt(int(fd), req, net.VirtioNetHdrLen)
	})
	if err != nil {
		return err
	}

	if opErr != nil {
		return opErr
	}

	return nil
}
