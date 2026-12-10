package mqsteer

import (
    "encoding/binary"
    "testing"
)

func TestSelectors(t *testing.T) {
    s, err := selectors([]byte(`{"inbounds":[{"type":"tun","interface_name":"thronemq-tun","stack":"go"}],"route":{"rules":[{"process_name":["Antigravity.exe","ThroneCore.exe"]},{"process_path":"C:\\Apps\\app.exe"},{"process_path_regex":"(?i)\\\\agy\\.exe$"},{"invert":true,"process_name":"browser.exe"},{"domain":["example.org"]}]}}`), `C:\Apps\extra.exe`)
    if err != nil || s == nil { t.Fatalf("%v %v", s, err) }
    cases := map[string]bool{
        `C:\Apps\ANTIGRAVITY.EXE`: true,
        `c:/apps/APP.exe`: true,
        `C:\bin\agy.exe`: true,
        `C:\Apps\browser.exe`: false,
        `C:\Apps\ThroneCore.exe`: false,
        `C:\Apps\extra.exe`: false,
    }
    for path, want := range cases {
        if got := s.matches([]string{path}); got != want { t.Errorf("%s: got %v want %v", path, got, want) }
    }
    s, err = selectors([]byte(`{"inbounds":[{"type":"tun","interface_name":"throne-tun"}],"route":{"rules":[{"process_name":"app.exe"}]}}`), "")
    if err != nil || s != nil { t.Fatalf("ordinary TUN captured: %v %v", s, err) }
}

func TestIPv4Checksum(t *testing.T) {
    p := make([]byte, 40)
    p[0] = 0x45
    binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
    p[8], p[9] = 64, 6
    copy(p[12:20], []byte{192,0,2,1,198,51,100,1})
    binary.BigEndian.PutUint16(p[20:22], 12345)
    binary.BigEndian.PutUint16(p[22:24], 443)
    p[32], p[33] = 0x50, 0x02
    v, ok := parsePacket(p)
    if !ok || !v.syn || v.key.source.Port()!=12345 { t.Fatal("invalid packet parse") }
    fixChecksums(p, v)
    if finishSum(sumWords(p[:20], 0)) != 0 { t.Fatal("IP checksum") }
    sum := sumWords(p[12:20], 20+6)
    if finishSum(sumWords(p[20:], sum)) != 0 { t.Fatal("TCP checksum") }
    p[6] = 0x20
    if _, ok := parsePacket(p); ok { t.Fatal("fragment accepted as complete packet") }
}

func TestIPv6UDPChecksum(t *testing.T) {
    p := make([]byte, 51)
    p[0], p[6], p[7] = 0x60, 17, 64
    binary.BigEndian.PutUint16(p[4:6], 11)
    p[8], p[24], p[23], p[39] = 0xfd, 0xfd, 1, 2
    binary.BigEndian.PutUint16(p[40:42], 1000)
    binary.BigEndian.PutUint16(p[42:44], 443)
    binary.BigEndian.PutUint16(p[44:46], 11)
    copy(p[48:], "abc")
    v, ok := parsePacket(p)
    if !ok || !v.v6 || v.key.proto!=17 { t.Fatal("invalid UDP parse") }
    fixChecksums(p,v)
    sum := sumWords(p[8:40], 11+17)
    if finishSum(sumWords(p[40:],sum)) != 0 { t.Fatal("UDP checksum") }
}
