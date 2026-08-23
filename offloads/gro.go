package offloads

import (
	"bytes"
	"encoding/binary"
	"os"

	"github.com/sina-ghaderi/tcpip"
	"github.com/sina-ghaderi/tcpip/checksum"
	"github.com/sina-ghaderi/virtio/net"
)

type groStatus int
type canCoalesce int
type coalesceResult int

const maxPacketLen = int(^uint16(0))
const batchPacketProcess = 1 << 7

const (
	coalesceTooLarge coalesceResult = iota
	coalescePSHEnding
	coalesceItemInvalidCsum
	coalescePktInvalidCsum
	coalesceSuccess
)

const (
	coalescePrepend canCoalesce = iota - 1
	coalesceUnavailable
	coalesceAppend
)
const (
	groNoGroPacket groStatus = iota
	groTableInsert
	groMergePacket
)

type virtioGro struct {
	table        *flowTable
	udpSupported bool
}

type flowTable struct {
	ht               map[uint64]flowSignature
	flowPool         []flowSignature
	coalescedPackets []coalescedPacket
	bufferOffset     int
}

type flowSignature []packetKey
type packetKey uint64

type coalescedPacket struct {
	header             []byte
	payload            [][]byte
	payloadLen         int
	tcpSequenceNumber  uint32
	gsoSize            uint16
	tcpFlags           uint16
	ipHeaderLen        uint8
	transportHeaderLen uint8
	proto              uint8
	version            uint8
}

type packet struct {
	offset          []byte
	ipHeader        []byte
	transportHeader []byte
	proto           uint8
	version         uint8
}

func newVirtioGro(udpSupport bool) *virtioGro {
	g := new(virtioGro)
	g.table = newFlowTable()
	g.udpSupported = udpSupport
	return g
}

func newFlowTable() *flowTable {

	t := new(flowTable)
	t.ht = make(map[uint64]flowSignature, batchPacketProcess)
	t.coalescedPackets = make([]coalescedPacket, batchPacketProcess)
	t.flowPool = make([]flowSignature, batchPacketProcess)

	for i := range t.flowPool {
		t.flowPool[i] = make(flowSignature, 0, batchPacketProcess)
	}

	for i := range t.coalescedPackets {
		t.coalescedPackets[i] = coalescedPacket{
			payload: make([][]byte, 0, batchPacketProcess),
		}
	}

	return t
}

func (t *flowTable) newFlowInfo() flowSignature {

	if len(t.flowPool) == 0 {
		t.flowPool = make([]flowSignature, batchPacketProcess)
		for i := range t.flowPool {
			t.flowPool[i] = make(flowSignature, 0, batchPacketProcess)
		}
	}

	flow := t.flowPool[len(t.flowPool)-1]
	t.flowPool = t.flowPool[:len(t.flowPool)-1]
	return flow
}

func (t *flowTable) growCoalescedPackets() {

	if t.bufferOffset < len(t.coalescedPackets) {
		return
	}

	c := coalescedPacket{payload: make([][]byte, 0, batchPacketProcess)}
	t.coalescedPackets = append(t.coalescedPackets, c)
}

func (t *flowTable) getOrInsertFlow(key uint64, p packet) flowSignature {

	if flow, ok := t.ht[key]; ok {
		return flow
	}

	t.growCoalescedPackets()

	data := p.offset[len(p.ipHeader)+len(p.transportHeader):]
	mega := t.coalescedPackets[t.bufferOffset]
	mega.payloadLen = len(data)
	mega.payload = append(mega.payload, data)
	mega.header = p.offset[:len(p.ipHeader)+len(p.transportHeader)]

	mega.ipHeaderLen = uint8(len(p.ipHeader))
	mega.transportHeaderLen = uint8(len(p.transportHeader))
	mega.gsoSize = uint16(len(data))
	mega.proto = p.proto
	mega.version = p.version

	if p.proto == tcpip.ProtoTCP {
		tcp := tcpip.TCPHeader(p.transportHeader)
		mega.tcpSequenceNumber = tcp.Seq()
		mega.tcpFlags = tcp.Flags()
	}

	t.coalescedPackets[t.bufferOffset] = mega
	t.ht[key] = append(t.newFlowInfo(), packetKey(t.bufferOffset))
	t.bufferOffset = t.bufferOffset + 1
	return nil
}

func (t *flowTable) insertFlow(key uint64, p packet) {

	flow, ok := t.ht[key]
	if !ok {
		flow = t.newFlowInfo()
	}

	t.growCoalescedPackets()

	data := p.offset[len(p.ipHeader)+len(p.transportHeader):]
	mega := t.coalescedPackets[t.bufferOffset]
	mega.payloadLen = len(data)
	mega.payload = append(mega.payload, data)
	mega.header = p.offset[:len(p.ipHeader)+len(p.transportHeader)]

	mega.ipHeaderLen = uint8(len(p.ipHeader))
	mega.transportHeaderLen = uint8(len(p.transportHeader))
	mega.gsoSize = uint16(len(data))
	mega.proto = p.proto
	mega.version = p.version

	if p.proto == tcpip.ProtoTCP {
		tcp := tcpip.TCPHeader(p.transportHeader)
		mega.tcpSequenceNumber = tcp.Seq()
		mega.tcpFlags = tcp.Flags()
	}

	t.coalescedPackets[t.bufferOffset] = mega
	t.ht[key] = append(flow, packetKey(t.bufferOffset))
	t.bufferOffset = t.bufferOffset + 1

}

func (t *flowTable) resetFlowTable() {

	for _, flow := range t.ht {
		if len(t.flowPool) >= batchPacketProcess {
			break
		}
		flow = flow[:0]
		t.flowPool = append(t.flowPool, flow)
	}

	clear(t.ht)
	t.bufferOffset = 0

}

func newPacket(b []byte) (p packet, err error) {

	p.version, err = tcpip.Version(b)
	if err != nil {
		return p, err
	}

	var packetLen uint16

	if p.version == tcpip.IPv4 {
		iphdr, err := tcpip.NewIPv4Header(b)
		if err != nil {
			return p, err
		}

		p.ipHeader = b[:iphdr.HdrLen()]
		p.proto = iphdr.Protocol()
		packetLen = iphdr.TotalLen()

	} else {
		iphdr, err := tcpip.NewIPv6Header(b)
		if err != nil {
			return p, err
		}

		p.ipHeader = b[:tcpip.FixIPv6HdrLen]
		p.proto = iphdr.NextHeader()
		packetLen = iphdr.PayloadLen() + tcpip.FixIPv6HdrLen
	}

	p.offset = b[:packetLen]
	transport := b[len(p.ipHeader):packetLen]

	switch p.proto {
	case tcpip.ProtoTCP:
		tcp, err := tcpip.NewTCPHeader(transport)
		if err != nil {
			return p, err
		}

		p.transportHeader = transport[:tcp.HdrLen()]

	case tcpip.ProtoUDP:
		_, err := tcpip.NewUDPHeader(transport)
		if err != nil {
			return p, err
		}

		p.transportHeader = transport[:tcpip.FixUDPHdrLen]
	}

	return p, nil
}

func isGroCandidate(packet packet, udpEnable bool) bool {

	const minTcp4CanLen = tcpip.MinIPv4HdrLen + tcpip.MinTCPHdrLen
	const minUdp4CanLen = tcpip.MinIPv4HdrLen + tcpip.FixUDPHdrLen
	const minTcp6CanLen = tcpip.FixIPv6HdrLen + tcpip.MinTCPHdrLen
	const minUdp6CanLen = tcpip.FixIPv6HdrLen + tcpip.FixUDPHdrLen

	totalLen := len(packet.offset)

	if packet.version == tcpip.IPv4 {
		iphLen := tcpip.IPv4Header(packet.ipHeader).HdrLen()
		switch {
		case iphLen != tcpip.MinIPv4HdrLen:
			return false
		case packet.proto == tcpip.ProtoTCP && totalLen >= minTcp4CanLen:
			return true
		case !udpEnable:
			return false
		case packet.proto == tcpip.ProtoUDP && totalLen >= minUdp4CanLen:
			return true
		}
		return false
	}

	switch {
	case packet.proto == tcpip.ProtoTCP && totalLen >= minTcp6CanLen:
		return true
	case !udpEnable:
		return false
	case packet.proto == tcpip.ProtoUDP && totalLen >= minUdp6CanLen:
		return true
	}
	return false
}

func ipHdrCanCoalesce(ipa packet, ipb []byte) bool {

	vb := ipb[0] >> 4
	if vb != ipa.version {
		return false
	}

	if vb == tcpip.IPv4 {
		ipah := tcpip.IPv4Header(ipa.ipHeader)
		ipbh := tcpip.IPv4Header(ipb)

		switch {
		case ipah.ToS() != ipbh.ToS():
			return false
		case ipah.Flags() != ipbh.Flags():
			return false
		case ipah.TTL() != ipbh.TTL():
			return false
		}
		return true
	}

	ipah := tcpip.IPv6Header(ipa.ipHeader)
	ipbh := tcpip.IPv6Header(ipb)

	if ipah.TrafficClass() != ipbh.TrafficClass() ||
		ipah.HopLimit() != ipbh.HopLimit() {
		return false
	}
	return true
}

func (t *flowTable) canCoalescePacket(p packet, index packetKey) canCoalesce {

	target := t.coalescedPackets[index]

	if p.proto != target.proto {
		return coalesceUnavailable
	}

	if !ipHdrCanCoalesce(p, target.header) {
		return coalesceUnavailable
	}

	gsoSize := len(p.offset) - (len(p.ipHeader) + len(p.transportHeader))

	if p.proto == tcpip.ProtoUDP {
		if gsoSize > int(target.gsoSize) {
			return coalesceUnavailable
		}
		return coalesceAppend
	}

	tcph := tcpip.TCPHeader(p.transportHeader)
	if len(p.transportHeader) != int(target.transportHeaderLen) {
		return coalesceUnavailable
	}

	if len(p.transportHeader) > tcpip.MinTCPHdrLen {

		optOffset := len(p.ipHeader) + tcpip.MinTCPHdrLen
		optEndsAt := len(p.ipHeader) + len(p.transportHeader)
		opt1 := p.offset[optOffset:optEndsAt]
		optOffset = int(target.ipHeaderLen) + tcpip.MinTCPHdrLen
		optEndsAt = int(target.ipHeaderLen) + int(target.transportHeaderLen)
		hdr := target.header[optOffset:optEndsAt]
		if !bytes.Equal(opt1, hdr) {
			return coalesceUnavailable
		}
	}

	switch {
	case tcph.Seq() == target.tcpSequenceNumber+uint32(target.payloadLen):
		if target.tcpFlags&tcpip.TCPFlagPSH == tcpip.TCPFlagPSH {
			return coalesceUnavailable
		}

		if target.gsoSize == 0 ||
			target.payloadLen%int(target.gsoSize) != 0 {
			return coalesceUnavailable
		}

		if gsoSize > int(target.gsoSize) {
			return coalesceUnavailable
		}
		return coalesceAppend

	case tcph.Seq()+uint32(gsoSize) == target.tcpSequenceNumber:
		if tcph.Flags()&tcpip.TCPFlagPSH == tcpip.TCPFlagPSH {
			return coalesceUnavailable
		}

		if gsoSize < int(target.gsoSize) {
			return coalesceUnavailable
		}

		if gsoSize > int(target.gsoSize) && len(target.payload) > 1 {
			return coalesceUnavailable
		}
		return coalescePrepend
	}

	return coalesceUnavailable
}

func (t *flowTable) genericReceiveOffload(p packet) groStatus {

	payloadLen := len(p.offset) - len(p.ipHeader)
	if payloadLen < len(p.transportHeader) {
		return groNoGroPacket
	}

	if p.proto == tcpip.ProtoTCP &&
		payloadLen == len(p.transportHeader) {
		return groNoGroPacket
	}

	if p.proto == tcpip.ProtoTCP {
		flags := tcpip.TCPHeader(p.transportHeader).Flags()
		if flags != tcpip.TCPFlagACK {
			if flags != tcpip.TCPFlagACK|tcpip.TCPFlagPSH {
				return groNoGroPacket
			}
		}
	}

	if p.version == tcpip.IPv4 {
		iph := tcpip.IPv4Header(p.ipHeader)
		switch {
		case iph.Flags()&tcpip.IPv4FlagMF != 0:
			return groNoGroPacket
		case iph.FragOffset() != 0:
			return groNoGroPacket
		}
	}

	if !transportChecksumValid(p) {
		return groNoGroPacket
	}

	flowKey := fastFlowHash(p)
	flowPackets := t.getOrInsertFlow(flowKey, p)
	if flowPackets == nil {
		return groTableInsert
	}

	for i := len(flowPackets) - 1; i >= 0; i-- {
		flowPacketIndex := flowPackets[i]
		mode := t.canCoalescePacket(p, flowPacketIndex)
		if mode == coalesceUnavailable {
			continue
		}

		stat := t.coalescePacket(p, flowPacketIndex, mode)
		if stat == coalesceSuccess {
			return groMergePacket
		}
	}

	t.insertFlow(flowKey, p)
	return groTableInsert
}

func (t *flowTable) coalescePacket(p packet, index packetKey, mode canCoalesce) coalesceResult {

	target := t.coalescedPackets[index]
	hdrLen := len(p.ipHeader) + len(p.transportHeader)

	if target.payloadLen+len(p.offset) > maxPacketLen {
		return coalesceTooLarge
	}

	tcph := tcpip.TCPHeader(p.transportHeader)
	if mode == coalescePrepend {
		if tcph.FlagIsSet(tcpip.TCPFlagPSH) {
			return coalescePSHEnding
		}

		target.tcpSequenceNumber = tcph.Seq()
		target.header = p.offset[:hdrLen]
		target.payload = append(target.payload, nil)
		copy(target.payload[1:], target.payload)
		target.payload[0] = p.offset[hdrLen:]
		target.payloadLen += len(target.payload[0])

	} else {
		if p.proto == tcpip.ProtoTCP && tcph.FlagIsSet(tcpip.TCPFlagPSH) {
			target.tcpFlags |= tcpip.TCPFlagPSH
		}

		payload := p.offset[hdrLen:]
		target.payload = append(target.payload, payload)
		target.payloadLen += len(payload)
	}

	gsoSize := len(p.offset[hdrLen:])
	if gsoSize > int(target.gsoSize) {
		target.gsoSize = uint16(gsoSize)
	}

	t.coalescedPackets[index] = target
	return coalesceSuccess
}

func (p *virtioGro) send(f *os.File, b []byte) (n int, err error) {

	const maxHeaderLen = net.VirtioNetHdrLen +
		tcpip.MaxIPv4HdrLen + tcpip.MaxTCPHdrLen

	unchecked := b
	hdrbuf := make([]byte, maxHeaderLen)
	vnthdr := hdrbuf[:net.VirtioNetHdrLen]

	defer p.table.resetFlowTable()

	var packet packet

	for len(unchecked) > 0 {
		packet, err = newPacket(unchecked)
		if err != nil {
			break
		}

		unchecked = unchecked[len(packet.offset):]

		if p.prosessGro(packet) != groNoGroPacket {

			continue
		}

		clear(hdrbuf)
		hdrLen := len(packet.ipHeader) + len(packet.transportHeader)
		phdrs := packet.offset[:hdrLen]
		pdata := packet.offset[hdrLen:]

		err = writeVector(f, vnthdr, phdrs, len(pdata), [][]byte{pdata})
		if err != nil {
			break
		}
	}

	if err == tcpip.ErrShortBuffer && len(unchecked) < len(b) {
		err = nil
	}

	for i, mega := range p.table.coalescedPackets {
		if mega.header == nil {
			break
		}

		if err == nil {
			header := p.table.prepareCoalescedPacket(mega, hdrbuf)
			err = writeVector(f, vnthdr, header, mega.payloadLen, mega.payload)
		}

		// cleanup
		clean := coalescedPacket{payload: mega.payload[:0]}
		p.table.coalescedPackets[i] = clean
	}

	if err != nil {
		return n, err
	}

	if len(unchecked) != 0 {
		n = len(b) - len(unchecked)
	} else {
		n = len(b)
	}

	return n, err
}

func (p *virtioGro) prosessGro(packet packet) groStatus {

	if !isGroCandidate(packet, p.udpSupported) {
		return groNoGroPacket
	}

	return p.table.genericReceiveOffload(packet)
}

func (t *flowTable) prepareCoalescedPacket(mega coalescedPacket, buf []byte) []byte {

	hdr := buf[:net.VirtioNetHdrLen]
	header := buf[net.VirtioNetHdrLen : net.VirtioNetHdrLen+len(mega.header)]

	if len(mega.payload) < 2 {
		clear(hdr)
		return mega.header
	}

	vnetHeader := &net.VirtioNetHdr{
		Flags:      net.VirtioNetHdrNeedsCSUM,
		HdrLen:     uint16(mega.ipHeaderLen + mega.transportHeaderLen),
		GsoSize:    mega.gsoSize,
		CsumStart:  uint16(mega.ipHeaderLen),
		CsumOffset: 16,
	}

	copy(header, mega.header)

	var srcAddr, dstAddr []byte

	switch mega.version {
	case tcpip.IPv6:
		vnetHeader.GsoType = net.VirtioNetHdrGsoTCPV6

		iph := tcpip.IPv6Header(header)
		payloadLen := mega.payloadLen + len(header) - int(mega.ipHeaderLen)
		iph.SetPayloadLen(uint16(payloadLen))
		srcAddr = iph.SrcAddr()
		dstAddr = iph.DstAddr()

	case tcpip.IPv4:
		vnetHeader.GsoType = net.VirtioNetHdrGsoTCPV4
		iph := tcpip.IPv4Header(header)
		iph.SetChecksum(0)
		totalLen := mega.payloadLen + len(header)
		iph.SetTotalLen(uint16(totalLen))
		iphCSum := ^checksum.Checksum(header[:mega.ipHeaderLen], 0)
		iph.SetChecksum(iphCSum)
		srcAddr = iph.SrcAddr()
		dstAddr = iph.DstAddr()
	}

	segment := header[mega.ipHeaderLen:]
	segmentLen := uint16(len(segment))

	if mega.proto == tcpip.ProtoTCP {

		tcph := tcpip.TCPHeader(segment)
		tcph.SetFlags(mega.tcpFlags)
		psum := checksum.HeaderChecksumNoFold(
			mega.proto, srcAddr, dstAddr, segmentLen)
		tcph.SetChecksum(checksum.Checksum(nil, psum))

	} else {
		vnetHeader.CsumOffset = 6
		vnetHeader.GsoType = net.VirtioNetHdrGsoUDPL4
		psum := checksum.HeaderChecksumNoFold(
			mega.proto, srcAddr, dstAddr, segmentLen)
		udph := tcpip.UDPHeader(segment)
		udph.SetChecksum(checksum.Checksum(nil, psum))
	}

	vnetHeader.Encode(hdr)
	return header
}

func fastFlowHash(p packet) uint64 {
	hash := uint64(14695981039346656037)
	const prime uint64 = 1099511628211

	var srcPort, dstPort uint16
	var srcAddr, dstAddr []byte

	tcp := tcpip.TCPHeader(p.transportHeader)
	udp := tcpip.UDPHeader(p.transportHeader)

	if p.proto == tcpip.ProtoTCP {
		srcPort, dstPort = tcp.SrcPort(), tcp.DstPort()
	} else {
		srcPort, dstPort = udp.SrcPort(), udp.DstPort()
	}

	tuple := uint64(p.proto) |
		(uint64(srcPort) << 8) | (uint64(dstPort) << 24)
	hash ^= tuple
	hash *= prime

	if p.proto == tcpip.ProtoTCP {
		hash ^= uint64(tcp.Ack())
		hash *= prime
	}

	ipv4 := tcpip.IPv4Header(p.ipHeader)
	ipv6 := tcpip.IPv6Header(p.ipHeader)

	if p.version == tcpip.IPv6 {
		srcAddr, dstAddr = ipv6.SrcAddr(), ipv6.DstAddr()
		hash ^= binary.LittleEndian.Uint64(srcAddr[0:8])
		hash *= prime
		hash ^= binary.LittleEndian.Uint64(srcAddr[8:16])
		hash *= prime

		hash ^= binary.LittleEndian.Uint64(dstAddr[0:8])
		hash *= prime
		hash ^= binary.LittleEndian.Uint64(dstAddr[8:16])
		hash *= prime
	} else {
		srcAddr, dstAddr = ipv4.SrcAddr(), ipv4.DstAddr()
		hash ^= uint64(binary.LittleEndian.Uint32(srcAddr[0:4]))
		hash *= prime

		hash ^= uint64(binary.LittleEndian.Uint32(dstAddr[0:4]))
		hash *= prime
	}

	return hash
}

func transportChecksumValid(p packet) bool {
	var src, dst []byte
	switch p.version {
	case tcpip.IPv4:
		iph := tcpip.IPv4Header(p.ipHeader)
		src = iph.SrcAddr()
		dst = iph.DstAddr()
	case tcpip.IPv6:
		iph := tcpip.IPv6Header(p.ipHeader)
		src = iph.SrcAddr()
		dst = iph.DstAddr()
	}

	payload := p.offset[len(p.ipHeader):]
	cSum := checksum.HeaderChecksumNoFold(p.proto, src, dst, uint16(len(payload)))
	return ^checksum.Checksum(payload, cSum) == 0
}
