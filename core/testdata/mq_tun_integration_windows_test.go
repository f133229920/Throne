package tun

import (
    "net/netip"
    "testing"

    "github.com/sagernet/sing-tun/internal/winipcfg"
    "github.com/sagernet/sing/common/control"
    "github.com/sagernet/sing/common/x/list"
    "golang.org/x/sys/windows"
)

type mqTestMonitor struct{}

func (mqTestMonitor) Start() error { return nil }
func (mqTestMonitor) Close() error { return nil }
func (mqTestMonitor) DefaultInterface() *control.Interface { return nil }
func (mqTestMonitor) OverrideAndroidVPN() bool { return false }
func (mqTestMonitor) AndroidVPNEnabled() bool { return false }
func (mqTestMonitor) RegisterCallback(DefaultInterfaceUpdateCallback) *list.Element[DefaultInterfaceUpdateCallback] { return nil }
func (mqTestMonitor) UnregisterCallback(*list.Element[DefaultInterfaceUpdateCallback]) {}
func (mqTestMonitor) RegisterMyInterface(string) {}
func (mqTestMonitor) MyInterfaces() []string { return nil }

func TestMQDualTun(t *testing.T) {
    type adapter struct {
        dev *NativeTun
        luid winipcfg.LUID
        route netip.Prefix
        metric uint32
    }
    open := func(name, cidr, route string, metric uint32) adapter {
        t.Helper()
        options := Options{
            Name: name,
            Inet4Address: []netip.Prefix{netip.MustParsePrefix(cidr)},
            Inet4RouteAddress: []netip.Prefix{netip.MustParsePrefix(route)},
            MTU: 1500,
            AutoRoute: true,
            DNSMode: DNSModeDisabled,
            InterfaceMonitor: mqTestMonitor{},
        }
        dev, err := New(options)
        if err != nil { t.Fatal(err) }
        t.Cleanup(func() { _ = dev.Close() })
        if err := dev.Start(); err != nil { t.Fatal(err) }
        native := dev.(*NativeTun)
        return adapter{native, winipcfg.LUID(native.LUID()), options.Inet4RouteAddress[0], metric}
    }
    verify := func(a adapter) {
        t.Helper()
        row, err := a.luid.IPInterface(windows.AF_INET)
        if err != nil { t.Fatal(err) }
        if row.Metric != a.metric || row.UseAutomaticMetric { t.Fatalf("metric: got %d automatic=%v, want %d", row.Metric, row.UseAutomaticMetric, a.metric) }
        if a.metric != 0 && row.ForwardingEnabled { t.Fatal("secondary TUN forwarding is enabled") }
        routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
        if err != nil { t.Fatal(err) }
        for _, r := range routes {
            if r.InterfaceLUID == a.luid && r.DestinationPrefix.Prefix() == a.route { return }
        }
        t.Fatalf("route %s is missing", a.route)
    }
    primary := open("throne-tun", "192.0.2.1/30", "198.51.100.0/25", 0)
    secondary := open("thronemq-tun", "192.0.2.5/30", "203.0.113.0/25", 9999)
    if primary.luid == secondary.luid { t.Fatal("shared adapter") }
    verify(primary)
    verify(secondary)
    if err := secondary.dev.Close(); err != nil { t.Fatal(err) }
    verify(primary)
}
