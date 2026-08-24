package offloads

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/sina-ghaderi/tcpip"
	"github.com/sina-ghaderi/tcpip/checksum"
	"github.com/sina-ghaderi/virtio/net"
)

const maxOffloadSize = net.VirtioNetHdrLen + maxPacketLen

type virtioGso struct {
	header        net.VirtioNetHdr
	buffer        []byte
	offset        int
	counter       int
	firstSequence uint32
	proto         uint8
	version       uint8
}

var errBuffDrained = errors.New("buffer already drained")

func newVirtioGso() *virtioGso {
	buf := make([]byte, 0, maxOffloadSize)
	return &virtioGso{buffer: buf, offset: maxPacketLen}
}

func (p *virtioGso) recv(f *os.File, b []byte) (int, error) {

	n, err := p.copyPackets(b)
	if err != errBuffDrained {
		return n, err
	}

	n, err = f.Read(p.buffer[:cap(p.buffer)])
	if err != nil {
		return 0, err
	}

	if n < net.VirtioNetHdrLen {
		return 0, fmt.Errorf(
			"short read of virtio header: got %d bytes, want at least %d",
			n, net.VirtioNetHdrLen,
		)
	}

	p.buffer = p.buffer[:n]
	if err = p.processGso(); err != nil {
		p.buffer = p.buffer[:0]
		return 0, err
	}

	n, err = p.copyPackets(b)
	if err == errBuffDrained {
		return 0,
			errors.New("virtio GSO buffer drained after successful read")
	}

	return n, err
}

func (p *virtioGso) copyPackets(b []byte) (int, error) {

	if len(p.buffer) == 0 {
		return 0, errBuffDrained
	}

	if p.header.GsoType == net.VirtioNetHdrGsoNone {
		return p.copyPacket(b)
	} else {
		return p.copyGsoPackets(b)
	}
}

func (p *virtioGso) copyGsoPackets(b []byte) (int, error) {

	next := p.offset
	packet := p.buffer[net.VirtioNetHdrLen:]
	if next >= len(packet) {
		return 0, errBuffDrained
	}

	const clearFlags = tcpip.TCPFlagFIN | tcpip.TCPFlagPSH
	var srcAddrOffset, addrLen int
	header := p.header

	switch p.version {
	case tcpip.IPv4:
		srcAddrOffset = 12
		addrLen = tcpip.IPv4AddrLen
	case tcpip.IPv6:
		srcAddrOffset = 8
		addrLen = tcpip.IPv6AddrLen
	}

	user := b
	byteCopied := 0
	iphlen := int(header.CsumStart)
	gsoSize := int(header.GsoSize)
	index := p.counter

	for ; next < len(packet); index++ {

		endData := min(next+gsoSize, len(packet))
		dataLen := endData - next
		totalLen := int(header.HdrLen) + dataLen

		if len(user) < totalLen {
			p.offset = next
			p.counter = index
			if byteCopied > 0 {
				return byteCopied, nil
			} else {
				return 0, tcpip.ErrShortBuffer
			}
		}

		copy(user[:header.HdrLen], packet)

		if p.version == tcpip.IPv4 {
			if index > 0 {
				id := binary.BigEndian.Uint16(user[4:])
				id += uint16(index)
				binary.BigEndian.PutUint16(user[4:], id)
			}
			binary.BigEndian.PutUint16(user[2:], uint16(totalLen))
			ipv4CSum := ^checksum.Checksum(user[:iphlen], 0)
			binary.BigEndian.PutUint16(user[10:], ipv4CSum)
		} else {
			binary.BigEndian.PutUint16(user[4:], uint16(totalLen-iphlen))
		}

		if p.proto == tcpip.ProtoTCP {

			tcpSeq := p.firstSequence + uint32(gsoSize*index)
			binary.BigEndian.PutUint32(user[iphlen+4:], tcpSeq)
			if endData != len(packet) {
				user[iphlen+13] &^= clearFlags
			}

		} else {
			udphlen := uint16(dataLen) + header.HdrLen - header.CsumStart
			binary.BigEndian.PutUint16(user[iphlen+4:], udphlen)
		}

		copy(user[header.HdrLen:], packet[next:endData])

		tphdrlen := header.HdrLen - header.CsumStart
		lenForPseudo := uint16(dataLen) + tphdrlen
		srcAddr := packet[srcAddrOffset : srcAddrOffset+addrLen]
		dstAddr := packet[srcAddrOffset+addrLen : srcAddrOffset+addrLen*2]

		tpCSumNoFold := checksum.HeaderChecksumNoFold(
			p.proto, srcAddr, dstAddr, lenForPseudo,
		)

		application := user[iphlen:totalLen]
		tpCSum := ^checksum.Checksum(application, tpCSumNoFold)
		tpCsumOffset := header.CsumStart + header.CsumOffset
		binary.BigEndian.PutUint16(user[tpCsumOffset:], tpCSum)

		user = user[totalLen:]
		next = next + gsoSize
		byteCopied += totalLen
	}

	p.offset = next
	p.buffer = p.buffer[:0]
	p.counter = index
	return byteCopied, nil
}

func (p *virtioGso) copyPacket(b []byte) (int, error) {

	start, end := int(p.header.CsumStart), int(p.header.CsumOffset)
	packet := p.buffer[net.VirtioNetHdrLen:]

	if p.header.Flags&net.VirtioNetHdrNeedsCSUM != 0 {
		cSumAt := start + end
		initCsum := uint64(binary.BigEndian.Uint16(packet[cSumAt:]))
		packet[cSumAt], packet[cSumAt+1] = 0, 0
		sum := ^checksum.Checksum(packet[start:], initCsum)
		binary.BigEndian.PutUint16(packet[cSumAt:], sum)
	}

	if len(b) < len(packet) {
		return 0, tcpip.ErrShortBuffer
	}

	p.buffer = p.buffer[:0]
	return copy(b, packet), nil
}

func (p *virtioGso) processGso() error {

	var vnetHeader net.VirtioNetHdr
	vnetHeader.Decode(p.buffer)

	p.offset, p.counter = maxPacketLen, 0
	packet := p.buffer[net.VirtioNetHdrLen:]

	iphlen := int(vnetHeader.CsumStart)
	trhlen := int(vnetHeader.HdrLen) - int(vnetHeader.CsumStart)
	p.header = vnetHeader

	if len(packet) < 1 {
		return fmt.Errorf(
			"short read of virtio packet: got %d bytes after %d-byte header",
			len(packet), net.VirtioNetHdrLen,
		)
	}

	version := packet[0] >> 4

	switch version {
	case tcpip.IPv4:
		if len(packet) < tcpip.MinIPv4HdrLen {
			return fmt.Errorf(
				"short read of virtio IPv4 header: got %d bytes, want at least %d",
				len(packet), tcpip.MinIPv4HdrLen,
			)
		}
	case tcpip.IPv6:
		if len(packet) < tcpip.FixIPv6HdrLen {
			return fmt.Errorf(
				"short read of virtio IPv6 header: got %d bytes, want at least %d",
				len(packet), tcpip.FixIPv6HdrLen,
			)
		}
	default:
		return fmt.Errorf("invalid IP header version: %d", version)
	}

	if vnetHeader.GsoType == net.VirtioNetHdrGsoNone {
		var total uint16

		if version == tcpip.IPv4 {
			total = binary.BigEndian.Uint16(packet[2:])
		} else {
			total = binary.BigEndian.Uint16(packet[4:]) + tcpip.FixIPv6HdrLen
		}

		if int(total) > len(packet) {
			return fmt.Errorf(
				"short read of virtio IP packet: got %d bytes, want %d",
				len(packet), total,
			)
		}

		return nil
	}

	if version == tcpip.IPv4 {
		if iphlen < tcpip.MinIPv4HdrLen || iphlen > tcpip.MaxIPv4HdrLen {
			return fmt.Errorf(
				"invalid IPv4 virtio header length: got %d bytes, want %d-%d",
				iphlen, tcpip.MinIPv4HdrLen, tcpip.MaxIPv4HdrLen,
			)
		}
		got := int((packet[0] & 0x0f) << 2)
		if got != iphlen {
			return fmt.Errorf(
				"invalid IPv4 virtio header length: decoded %d bytes, want %d",
				got, iphlen,
			)
		}

		packet[10], packet[11] = 0, 0
	} else {
		if iphlen != tcpip.FixIPv6HdrLen {
			return fmt.Errorf(
				"invalid IPv6 virtio header length: got %d bytes, want %d",
				iphlen, tcpip.FixIPv6HdrLen,
			)
		}
	}

	var cSumAt uint16

	switch vnetHeader.GsoType {
	case net.VirtioNetHdrGsoTCPV4, net.VirtioNetHdrGsoTCPV6:

		if vnetHeader.GsoType == net.VirtioNetHdrGsoTCPV6 && version != tcpip.IPv6 {
			return fmt.Errorf(
				"mismatched IPv6 version and GSO type: version=%d, gso_type=%d",
				version, vnetHeader.GsoType,
			)
		}

		if vnetHeader.GsoType == net.VirtioNetHdrGsoTCPV4 && version != tcpip.IPv4 {
			return fmt.Errorf(
				"mismatched IPv4 version and GSO type: version=%d, gso_type=%d",
				version, vnetHeader.GsoType,
			)
		}

		if trhlen < tcpip.MinTCPHdrLen {
			return fmt.Errorf(
				"invalid TCP header length: got %d bytes, want at least %d",
				trhlen, tcpip.MinTCPHdrLen,
			)
		}

		if trhlen > tcpip.MaxTCPHdrLen {
			return fmt.Errorf(
				"invalid TCP header length: got %d bytes, want at most %d",
				trhlen, tcpip.MaxTCPHdrLen,
			)
		}

		if len(packet) < int(vnetHeader.HdrLen) {
			return fmt.Errorf(
				"short read of virtio IP packet: got %d bytes, want at least %d",
				len(packet), vnetHeader.HdrLen,
			)
		}

		gotTCPHdrLen := int((packet[iphlen+12] >> 4) << 2)
		if gotTCPHdrLen != trhlen {
			return fmt.Errorf(
				"invalid TCP header length: decoded %d bytes, want %d",
				gotTCPHdrLen, trhlen,
			)
		}

		if vnetHeader.CsumOffset != 16 {
			return fmt.Errorf(
				"invalid virtio TCP csum_offset: got %d, want 16",
				vnetHeader.CsumOffset,
			)
		}

		if vnetHeader.GsoSize == 0 {
			return errors.New("invalid virtio GSO size: got 0")
		}

		p.proto = tcpip.ProtoTCP
		p.firstSequence = binary.BigEndian.Uint32(packet[iphlen+4:])
		cSumAt = vnetHeader.CsumStart + 16

	case net.VirtioNetHdrGsoUDPL4:

		if trhlen != tcpip.FixUDPHdrLen {
			return fmt.Errorf(
				"invalid UDP header length: got %d bytes, want %d",
				trhlen, tcpip.FixUDPHdrLen,
			)
		}

		if len(packet) < int(vnetHeader.HdrLen) {
			return fmt.Errorf(
				"short read of virtio IP packet: got %d bytes, want at least %d",
				len(packet), vnetHeader.HdrLen,
			)
		}

		if vnetHeader.CsumOffset != 8 {
			return fmt.Errorf(
				"invalid virtio UDP csum_offset: got %d, want 8",
				vnetHeader.CsumOffset,
			)
		}

		if vnetHeader.GsoSize == 0 {
			return errors.New("invalid virtio GSO size: got 0")
		}

		p.proto = tcpip.ProtoUDP
		cSumAt = vnetHeader.CsumStart + 8

	default:
		return fmt.Errorf(
			"unsupported virtio GSO type: got %d", vnetHeader.GsoType,
		)
	}

	packet[cSumAt], packet[cSumAt+1] = 0, 0

	p.offset = int(vnetHeader.HdrLen)
	p.version = version
	return nil
}
