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
    windows.write_text(w)
    interfaces.write_text(i)
    monitor.write_text(m)
    (root / "mq_secondary_windows.go").write_text(helper)


if __name__ == "__main__":
    patch(Path(sys.argv[1]))
