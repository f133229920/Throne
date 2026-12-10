package mqsteer

import (
    "fmt"
    "io"
    "net"
    "net/netip"
    "os"
    "os/exec"
    "path/filepath"
    "testing"
    "time"

    "ThroneCore/internal/boxmain"

    tun "github.com/sagernet/sing-tun"
    "github.com/sagernet/sing/common/control"
    "github.com/sagernet/sing/common/x/list"
)

type testMonitor struct{}

func (testMonitor) Start() error { return nil }
func (testMonitor) Close() error { return nil }
func (testMonitor) DefaultInterface() *control.Interface { return nil }
func (testMonitor) OverrideAndroidVPN() bool { return false }
func (testMonitor) AndroidVPNEnabled() bool { return false }
func (testMonitor) RegisterCallback(tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] { return nil }
func (testMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (testMonitor) RegisterMyInterface(string) {}
func (testMonitor) MyInterfaces() []string { return nil }

func socksMock(t *testing.T) int {
    t.Helper()
    listener, err := net.Listen("tcp4","127.0.0.1:0")
    if err != nil { t.Fatal(err) }
    t.Cleanup(func(){ listener.Close() })
    go func(){
        for {
            c, err := listener.Accept()
            if err != nil { return }
            go func(c net.Conn){
                defer c.Close()
                _ = c.SetDeadline(time.Now().Add(25*time.Second))
                var h [4]byte
                if _, err := io.ReadFull(c,h[:2]); err != nil || h[0]!=5 { return }
                if _, err := io.CopyN(io.Discard,c,int64(h[1])); err != nil { return }
                if _, err := c.Write([]byte{5,0}); err != nil { return }
                if _, err := io.ReadFull(c,h[:]); err != nil || h[0]!=5 { return }
                size := 0
                switch h[3] {
                case 1: size=4
                case 4: size=16
                case 3:
                    var n [1]byte
                    if _,err:=io.ReadFull(c,n[:]); err!=nil { return }
                    size=int(n[0])
                default: return
                }
                if _,err:=io.CopyN(io.Discard,c,int64(size+2));err!=nil { return }
                if h[1]==1 {
                    if _,err:=c.Write([]byte{5,0,0,1,127,0,0,1,0,0});err!=nil { return }
                    var p [5]byte
                    if _,err:=io.ReadFull(c,p[:]);err!=nil { return }
                    _,_ = c.Write(p[:])
                    return
                }
                if h[1]!=3 { return }
                u,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
                if err!=nil { return }
                defer u.Close()
                _ = u.SetDeadline(time.Now().Add(20*time.Second))
                port:=u.LocalAddr().(*net.UDPAddr).Port
                if _,err:=c.Write([]byte{5,0,0,1,127,0,0,1,byte(port>>8),byte(port)});err!=nil { return }
                p:=make([]byte,65535)
                n,from,err:=u.ReadFromUDP(p)
                if err==nil { _,_ = u.WriteToUDP(p[:n],from) }
                _,_ = io.Copy(io.Discard,c)
            }(c)
        }
    }()
    return listener.Addr().(*net.TCPAddr).Port
}

func TestMQChild(t *testing.T) {
    if os.Getenv("MQ_TEST_CHILD")!="1" { t.Skip("child process only") }
    for _, network:=range []string{"tcp4","udp4"} {
        target:="198.51.100.55:443"
        if network=="udp4" { target="203.0.113.55:443" }
        c,err:=net.DialTimeout(network,target,12*time.Second)
        if err!=nil { t.Fatal(network,err) }
        _=c.SetDeadline(time.Now().Add(12*time.Second))
        if _,err=c.Write([]byte("hello"));err!=nil { c.Close();t.Fatal(network,err) }
        var p [5]byte
        _,err=io.ReadFull(c,p[:])
        c.Close()
        if err!=nil || string(p[:])!="hello" { t.Fatalf("%s reply %q: %v",network,p,err) }
    }
}

func TestPrioritySteering(t *testing.T) {
    primary,err:=tun.New(tun.Options{
        Name:"throne-tun",
        Inet4Address:[]netip.Prefix{netip.MustParsePrefix("192.0.2.1/30")},
        Inet4RouteAddress:[]netip.Prefix{
            netip.MustParsePrefix("198.51.100.55/32"),
            netip.MustParsePrefix("203.0.113.55/32"),
            netip.MustParsePrefix("198.51.100.56/32"),
        },
        MTU:1500, AutoRoute:true, DNSMode:tun.DNSModeDisabled, InterfaceMonitor:testMonitor{},
    })
    if err!=nil { t.Fatal(err) }
    defer primary.Close()
    if err=primary.Start();err!=nil { t.Fatal(err) }
    observed:=make(chan flowKey,128)
    go func(){
        p:=make([]byte,65535)
        for {
            n,err:=primary.Read(p)
            if err!=nil { return }
            if v,ok:=parsePacket(p[:n]);ok {
                select { case observed<-v.key: default: }
            }
        }
    }()
    port:=socksMock(t)
    data:=[]byte(fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[{"type":"tun","tag":"tun-in","interface_name":"thronemq-tun","address":["192.0.2.5/30"],"mtu":1500,"auto_route":false,"dns_mode":"disabled","stack":"go"}],"outbounds":[{"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":%d}],"route":{"find_process":true,"rules":[{"process_name":["mq-selected.exe"],"action":"route","outbound":"proxy"}],"final":"proxy"}}`,port))
    box,cancel,err:=boxmain.Create(data,nil)
    if err!=nil { t.Fatal(err) }
    defer box.CloseWithTimeout(cancel,5*time.Second,t.Log,true)
    stop,err:=Start(data,"")
    if err!=nil { t.Fatal(err) }
    if stop==nil { t.Fatal("capture not started") }
    defer stop()

    exe,err:=os.Executable()
    if err!=nil { t.Fatal(err) }
    bytes,err:=os.ReadFile(exe)
    if err!=nil { t.Fatal(err) }
    child:=filepath.Join(t.TempDir(),"mq-selected.exe")
    if err=os.WriteFile(child,bytes,0755);err!=nil { t.Fatal(err) }
    cmd:=exec.Command(child,"-test.run=^TestMQChild$","-test.v")
    cmd.Env=append(os.Environ(),"MQ_TEST_CHILD=1")
    if output,err:=cmd.CombinedOutput();err!=nil { t.Fatalf("selected connection failed: %v\n%s",err,output) }

    go func(){ c,_:=net.DialTimeout("tcp4","198.51.100.56:443",3*time.Second);if c!=nil { c.Close() } }()
    deadline:=time.After(5*time.Second)
    for {
        select {
        case f:=<-observed:
            if f.target.Addr()==netip.MustParseAddr("198.51.100.55") || f.target.Addr()==netip.MustParseAddr("203.0.113.55") { t.Fatalf("selected flow leaked to primary: %v",f) }
            if f.target.Addr()==netip.MustParseAddr("198.51.100.56") { return }
        case <-deadline:
            t.Fatal("unselected packet did not reach primary TUN")
        }
    }
}
