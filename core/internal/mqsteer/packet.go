package mqsteer

import (
    "encoding/binary"
    "net/netip"
)

type flowKey struct {
    source netip.AddrPort
    target netip.AddrPort
    proto uint8
}

func (f flowKey) reverse() flowKey { return flowKey{f.target, f.source, f.proto} }

type packetInfo struct {
    key flowKey
    offset int
    end int
    v6 bool
    syn bool
    rst bool
}

func parsePacket(p []byte) (packetInfo, bool) {
    var v packetInfo
    if len(p) == 0 { return v, false }
    var a, b netip.Addr
    var protocol uint8
    switch p[0] >> 4 {
    case 4:
        if len(p) < 20 { return v, false }
        v.offset = int(p[0]&15)*4
        v.end = int(binary.BigEndian.Uint16(p[2:4]))
        if v.offset < 20 || v.end > len(p) || v.end < v.offset || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 { return v, false }
        a = netip.AddrFrom4([4]byte(p[12:16]))
        b = netip.AddrFrom4([4]byte(p[16:20]))
        protocol = p[9]
    case 6:
        if len(p) < 40 { return v, false }
        v.v6 = true
        v.offset = 40
        v.end = 40+int(binary.BigEndian.Uint16(p[4:6]))
        if v.end > len(p) { return v, false }
        a = netip.AddrFrom16([16]byte(p[8:24]))
        b = netip.AddrFrom16([16]byte(p[24:40]))
        protocol = p[6]
        for protocol == 0 || protocol == 43 || protocol == 60 || protocol == 44 {
            if v.offset+8 > v.end { return v, false }
            next := p[v.offset]
            if protocol == 44 {
                if binary.BigEndian.Uint16(p[v.offset+2:v.offset+4]) != 0 { return v, false }
                v.offset += 8
            } else {
                v.offset += (int(p[v.offset+1])+1)*8
            }
            protocol = next
        }
    default:
        return v, false
    }
    if v.offset+8 > v.end { return v, false }
    if protocol == 6 {
        if v.offset+20 > v.end { return v, false }
        size := int(p[v.offset+12]>>4)*4
        if size < 20 || v.offset+size > v.end { return v, false }
        flags := p[v.offset+13]
        v.syn = flags&0x12 == 0x02
        v.rst = flags&0x04 != 0
    } else if protocol == 17 {
        size := int(binary.BigEndian.Uint16(p[v.offset+4:v.offset+6]))
        if size < 8 || v.offset+size != v.end { return v, false }
    } else {
        return v, false
    }
    v.key = flowKey{netip.AddrPortFrom(a, binary.BigEndian.Uint16(p[v.offset:v.offset+2])), netip.AddrPortFrom(b, binary.BigEndian.Uint16(p[v.offset+2:v.offset+4])), protocol}
    return v, true
}

func sumWords(p []byte, sum uint32) uint32 {
    for len(p) >= 2 {
        sum += uint32(binary.BigEndian.Uint16(p[:2]))
        p = p[2:]
    }
    if len(p) != 0 { sum += uint32(p[0]) << 8 }
    return sum
}

func finishSum(sum uint32) uint16 {
    for sum >> 16 != 0 { sum = (sum & 65535) + (sum >> 16) }
    return ^uint16(sum)
}

func fixChecksums(p []byte, v packetInfo) {
    if !v.v6 {
        p[10], p[11] = 0, 0
        binary.BigEndian.PutUint16(p[10:12], finishSum(sumWords(p[:v.offset], 0)))
    }
    offset := v.offset+6
    if v.key.proto == 6 { offset = v.offset+16 }
    p[offset], p[offset+1] = 0, 0
    length := uint32(v.end-v.offset)
    var sum uint32
    if v.v6 { sum = sumWords(p[8:40], (length>>16)+(length&65535)+uint32(v.key.proto)) } else { sum = sumWords(p[12:20], length+uint32(v.key.proto)) }
    check := finishSum(sumWords(p[v.offset:v.end], sum))
    if check == 0 { check = 65535 }
    binary.BigEndian.PutUint16(p[offset:offset+2], check)
}
