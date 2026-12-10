package mqsteer

import (
    "context"
    "fmt"
    "log"
    "os"
    "sync"
    "sync/atomic"
    "time"

    "github.com/sagernet/sing-box/common/process"
    "github.com/sagernet/sing-box/common/windivert"
    tun "github.com/sagernet/sing-tun"
)

type flow struct {
    selected bool
    expires time.Time
    addr windivert.Address
}

type steering struct {
    selector *selector
    searcher process.Searcher
    receive *windivert.Handle
    send *windivert.Handle
    closing atomic.Bool
    done chan struct{}
    mu sync.Mutex
    sendMu sync.Mutex
    flows map[flowKey]flow
    sweep time.Time
}

func Start(data []byte, extra string) (func(), error) {
    s, err := selectors(data, extra)
    if err != nil || s == nil { return nil, err }
    searcher, err := process.NewSearcher(process.Config{})
    if err != nil { return nil, err }
    receiver, err := windivert.Open(windivert.MQOutbound(), windivert.LayerNetwork, windivert.PriorityHighest-1, 0)
    if err != nil { searcher.Close(); return nil, fmt.Errorf("ThroneMQ packet capture: %w", err) }
    sender, err := windivert.Open(nil, windivert.LayerNetwork, windivert.PriorityHighest-2, windivert.FlagSendOnly)
    if err != nil { receiver.Close(); searcher.Close(); return nil, err }
    st := &steering{selector:s, searcher:searcher, receive:receiver, send:sender, done:make(chan struct{}), flows:make(map[flowKey]flow)}
    if !tun.MQSetReply(st.reply) {
        receiver.Close()
        sender.Close()
        searcher.Close()
        return nil, fmt.Errorf("ThroneMQ TUN is not available")
    }
    go st.run()
    return st.close, nil
}

func (s *steering) choose(v packetInfo, addr windivert.Address) (bool, bool) {
    now := time.Now()
    s.mu.Lock()
    if now.Sub(s.sweep) > 10*time.Second {
        for k, f := range s.flows {
            if now.After(f.expires) { delete(s.flows, k) }
        }
        s.sweep = now
    }
    existing, ok := s.flows[v.key]
    ttl := 2*time.Minute
    if v.key.proto == 6 { ttl = 30*time.Minute }
    if ok && now.Before(existing.expires) && !v.syn {
        existing.expires = now.Add(ttl)
        existing.addr = addr
        s.flows[v.key] = existing
        s.mu.Unlock()
        return existing.selected, true
    }
    s.mu.Unlock()

    if v.key.proto == 6 && !v.syn { return false, false }
    network := "tcp"
    if v.key.proto == 17 { network = "udp" }
    owner, err := s.searcher.FindProcessInfo(context.Background(), network, v.key.source, v.key.target)
    for i := 0; i < 2 && err != nil; i++ {
        time.Sleep(time.Millisecond)
        owner, err = s.searcher.FindProcessInfo(context.Background(), network, v.key.source, v.key.target)
    }
    selected := err == nil && owner != nil && owner.ProcessID != uint32(os.Getpid()) && s.selector.matches(owner.ProcessPaths)
    if ok && now.Before(existing.expires) && existing.selected && err != nil { selected = true }
    s.mu.Lock()
    if len(s.flows) >= 65536 && !ok {
        for k, f := range s.flows {
            if !f.selected { delete(s.flows, k); break }
        }
        if len(s.flows) >= 65536 {
            s.mu.Unlock()
            return selected, false
        }
    }
    s.flows[v.key] = flow{selected:selected, expires:now.Add(ttl), addr:addr}
    s.mu.Unlock()
    return selected, true
}

func (s *steering) run() {
    defer close(s.done)
    p := make([]byte, windivert.MTUMax)
    for {
        n, addr, err := s.receive.Recv(p)
        if err != nil {
            if !s.closing.Load() { log.Printf("ThroneMQ capture stopped: %v", err) }
            return
        }
        packet := p[:n]
        if v, ok := parsePacket(packet); !s.closing.Load() && ok && !v.key.target.Addr().IsLoopback() && !v.key.target.Addr().IsMulticast() {
            selected, registered := s.choose(v, addr)
            if selected {
                if registered {
                    fixChecksums(packet, v)
                    tun.MQInjectPacket(packet)
                }
                continue
            }
        }
        if _, err := s.receive.Send(packet, &addr); err != nil && !s.closing.Load() {
            log.Printf("ThroneMQ packet forwarding failed: %v", err)
        }
    }
}

func (s *steering) reply(p []byte) (bool, error) {
    v, ok := parsePacket(p)
    if !ok { return false, nil }
    s.mu.Lock()
    f, found := s.flows[v.key.reverse()]
    s.mu.Unlock()
    if !found || !f.selected { return false, nil }
    s.sendMu.Lock()
    defer s.sendMu.Unlock()
    if s.closing.Load() { return true, os.ErrClosed }
    addr := f.addr
    addr.SetOutbound(false)
    addr.SetIPv6(v.v6)
    addr.SetIPChecksum(!v.v6)
    addr.SetTCPChecksum(v.key.proto == 6)
    addr.SetUDPChecksum(v.key.proto == 17)
    _, err := s.send.Send(p, &addr)
    return true, err
}

func (s *steering) close() {
    if s.closing.Swap(true) { return }
    _ = s.receive.MQShutdownRecv()
    <-s.done
    _ = s.receive.Close()
    tun.MQSetReply(nil)
    s.sendMu.Lock()
    _ = s.send.Close()
    s.sendMu.Unlock()
    _ = s.searcher.Close()
}
