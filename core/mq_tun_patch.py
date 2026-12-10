import sys
from pathlib import Path


def replace_once(content, old, new):
    if content.count(old) != 1:
        raise RuntimeError(f"Expected one occurrence: {old}")
    return content.replace(old, new)


def patch(root):
    windows = root / "tun_windows.go"
    interfaces = root / "tun_interface_windows.go"
    monitor = root / "monitor_windows.go"
    w = windows.read_text()
    i = interfaces.read_text()
    m = monitor.read_text()
    w = replace_once(w, "inetIf.ForwardingEnabled = true", 'inetIf.ForwardingEnabled = !mqSecondaryTun(t.options.Name)')
    w = replace_once(w, "inetIf.Metric = 0", "inetIf.Metric = mqTunMetric(t.options.Name)")
    w = replace_once(w, "inet6If.Metric = 0", "inet6If.Metric = mqTunMetric(t.options.Name)")
    w = replace_once(w, "inet6If.NLMTU = t.options.MTU", "inet6If.NLMTU = t.options.MTU\n\t\tif mqSecondaryTun(t.options.Name) {\n\t\t\tinet6If.ForwardingEnabled = false\n\t\t}")
    i = replace_once(i, "row.Metric == 0", "row.Metric == mqTunMetric(t.options.Name)")
    i = replace_once(i, "tunRow.Metric = 0", "tunRow.Metric = mqTunMetric(t.options.Name)")
    i = replace_once(i, "\t\t\tif !row.WeakHostSend {", "\t\t\tif mqSecondaryTun(t.options.Name) || !row.WeakHostSend {")
    m = replace_once(m, '"sync"', '"sync"\n\t"strings"')
    m = replace_once(m, "if ifrow.Type == winipcfg.IfTypePropVirtual || ifrow.Type == winipcfg.IfTypeSoftwareLoopback {", 'name := strings.ToLower(ifrow.Alias())\n\t\tif strings.HasPrefix(name, "throne-tun") || strings.HasPrefix(name, "thronemq-tun") || ifrow.Type == winipcfg.IfTypePropVirtual || ifrow.Type == winipcfg.IfTypeSoftwareLoopback {')
    helper = """package tun

func mqSecondaryTun(name string) bool {
    return name == "thronemq-tun"
}

func mqTunMetric(name string) uint32 {
    if mqSecondaryTun(name) {
        return 9999
    }
    return 0
}
"""
    w = replace_once(w, "type NativeTun struct {", "type NativeTun struct {\n\tmqMu sync.Mutex\n\tmqPackets [][]byte\n\tmqReply func([]byte) (bool, error)")
    w = replace_once(w, "\treturn nativeTun, nil\n}", "\tif mqSecondaryTun(options.Name) {\n\t\tmqActiveTun.Store(nativeTun)\n\t}\n\treturn nativeTun, nil\n}")
    w = replace_once(w, "func (t *NativeTun) receiveInto(buffer []byte) (int, error) {\n\tt.running.Add(1)\n\tdefer t.running.Done()", "func (t *NativeTun) receiveInto(buffer []byte) (int, error) {\n\tt.running.Add(1)\n\tdefer t.running.Done()\n\tif n := t.mqReceive(buffer); n != 0 { return n, nil }")
    w = replace_once(w, "\tfor _, segment := range segments {\n\t\tpacketSize += len(segment)\n\t}\n\tpacket, errno := t.session.AllocateSendPacket(packetSize)", "\tfor _, segment := range segments {\n\t\tpacketSize += len(segment)\n\t}\n\tif handled, err := t.mqTransmit(segments, packetSize); handled { return err }\n\tpacket, errno := t.session.AllocateSendPacket(packetSize)")
    w = replace_once(w, "\t\tt.close.Store(1)\n", "\t\tt.close.Store(1)\n\t\tmqActiveTun.CompareAndSwap(t, nil)\n\t\tt.mqMu.Lock()\n\t\tt.mqPackets = nil\n\t\tt.mqReply = nil\n\t\tt.mqMu.Unlock()\n")
    helper = helper.replace("package tun\n", "package tun\n\nimport (\n \"sync/atomic\"\n \"golang.org/x/sys/windows\"\n)\n") + """
var mqActiveTun atomic.Pointer[NativeTun]

func MQSetReply(fn func([]byte) (bool, error)) bool {
    t := mqActiveTun.Load()
    if t == nil { return false }
    t.mqMu.Lock()
    defer t.mqMu.Unlock()
    if t.close.Load() != 0 { return false }
    t.mqReply = fn
    return true
}

func MQInjectPacket(packet []byte) bool {
    t := mqActiveTun.Load()
    if t == nil { return false }
    t.mqMu.Lock()
    defer t.mqMu.Unlock()
    if t.close.Load() != 0 || len(t.mqPackets) >= 2048 { return false }
    t.mqPackets = append(t.mqPackets, append([]byte(nil), packet...))
    return windows.SetEvent(t.readWait) == nil
}

func (t *NativeTun) mqReceive(buffer []byte) int {
    t.mqMu.Lock()
    defer t.mqMu.Unlock()
    for len(t.mqPackets) != 0 {
        p := t.mqPackets[0]
        t.mqPackets[0] = nil
        t.mqPackets = t.mqPackets[1:]
        if len(p) <= len(buffer) { return copy(buffer, p) }
    }
    t.mqPackets = nil
    return 0
}

func (t *NativeTun) mqTransmit(segments [][]byte, size int) (bool, error) {
    t.mqMu.Lock()
    reply := t.mqReply
    t.mqMu.Unlock()
    if reply == nil { return false, nil }
    if len(segments) == 1 { return reply(segments[0]) }
    p := make([]byte, 0, size)
    for _, s := range segments { p = append(p, s...) }
    return reply(p)
}
"""
    windows.write_text(w)
    interfaces.write_text(i)
    monitor.write_text(m)
    (root / "mq_secondary_windows.go").write_text(helper)


if __name__ == "__main__":
    patch(Path(sys.argv[1]))
