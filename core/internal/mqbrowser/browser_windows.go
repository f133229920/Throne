package mqbrowser

import (
    "crypto/rand"
    "encoding/hex"
    "encoding/json"
    "errors"
    "fmt"
    "log"
    "net"
    "net/http"
    "runtime"
    "sync"
    "time"
    "unsafe"

    "golang.org/x/sys/windows"
    "golang.org/x/sys/windows/registry"
)

const (
    optionPerConnection = 75
    connFlags = 1
    connAutoURL = 4
    connFlagsUI = 10
    proxyDirect = 1
    proxyManual = 2
    proxyAutoURL = 4
    recoveryKey = `Software\ThroneMQ`
    recoveryValue = "BrowserProxyRecovery"
)

var (
    wininet = windows.NewLazySystemDLL("wininet.dll")
    queryOption = wininet.NewProc("InternetQueryOptionW")
    setOption = wininet.NewProc("InternetSetOptionW")
    globalFree = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
    stateMu sync.Mutex
    active *browserProxy
)

type connOption struct {
    option uint32
    value uint64
}

type connOptions struct {
    size uint32
    connection *uint16
    count uint32
    errorIndex uint32
    options *connOption
}

type proxySettings struct {
    Flags uint32
    URL string
}

type recovery struct {
    Previous proxySettings
    OwnedURL string
}

type browserProxy struct {
    server *http.Server
    record recovery
    mutex windows.Handle
}

func querySettings() (proxySettings, error) {
    for _, flag := range []uint32{connFlagsUI, connFlags} {
        opts := []connOption{{option:flag}, {option:connAutoURL}}
        list := connOptions{connection:nil,count:uint32(len(opts)),options:&opts[0]}
        list.size=uint32(unsafe.Sizeof(list))
        size:=list.size
        ok,_,err:=queryOption.Call(0,optionPerConnection,uintptr(unsafe.Pointer(&list)),uintptr(unsafe.Pointer(&size)))
        if ok==0 {
            if opts[1].value!=0 { globalFree.Call(uintptr(opts[1].value)) }
            if flag==connFlags { return proxySettings{}, fmt.Errorf("InternetQueryOption: %w",err) }
            continue
        }
        result:=proxySettings{Flags:uint32(opts[0].value)}
        if opts[1].value!=0 {
            result.URL=windows.UTF16PtrToString((*uint16)(unsafe.Pointer(uintptr(opts[1].value))))
            globalFree.Call(uintptr(opts[1].value))
        }
        return result,nil
    }
    return proxySettings{},errors.New("cannot query Windows proxy settings")
}

func writeSettings(s proxySettings) error {
    value,err:=windows.UTF16PtrFromString(s.URL)
    if err!=nil { return err }
    opts:=[]connOption{{option:connFlags,value:uint64(s.Flags)},{option:connAutoURL,value:uint64(uintptr(unsafe.Pointer(value)))}}
    list:=connOptions{count:uint32(len(opts)),options:&opts[0]}
    list.size=uint32(unsafe.Sizeof(list))
    ok,_,callErr:=setOption.Call(0,optionPerConnection,uintptr(unsafe.Pointer(&list)),uintptr(list.size))
    runtime.KeepAlive(value)
    runtime.KeepAlive(opts)
    if ok==0 { return fmt.Errorf("InternetSetOption: %w",callErr) }
    for _, option:=range []uintptr{39,95,37} { setOption.Call(0,option,0,0) }
    return nil
}

func getMutex() (windows.Handle,error) {
    name,_:=windows.UTF16PtrFromString("Local\\ThroneMQBrowserProxy")
    h,err:=windows.CreateMutex(nil,false,name)
    if err!=nil {
        if h!=0 { windows.CloseHandle(h) }
        return 0,err
    }
    return h,nil
}

func saveRecovery(r recovery) error {
    k,_,err:=registry.CreateKey(registry.CURRENT_USER,recoveryKey,registry.SET_VALUE)
    if err!=nil { return err }
    defer k.Close()
    b,err:=json.Marshal(r)
    if err!=nil { return err }
    return k.SetStringValue(recoveryValue,string(b))
}

func readRecovery() (recovery,error) {
    k,err:=registry.OpenKey(registry.CURRENT_USER,recoveryKey,registry.QUERY_VALUE)
    if err!=nil { return recovery{},err }
    defer k.Close()
    s,_,err:=k.GetStringValue(recoveryValue)
    if err!=nil { return recovery{},err }
    var r recovery
    err=json.Unmarshal([]byte(s),&r)
    return r,err
}

func clearRecovery() error {
    k,err:=registry.OpenKey(registry.CURRENT_USER,recoveryKey,registry.SET_VALUE)
    if errors.Is(err,registry.ErrNotExist) { return nil }
    if err!=nil { return err }
    defer k.Close()
    err=k.DeleteValue(recoveryValue)
    if errors.Is(err,registry.ErrNotExist) { return nil }
    return err
}

func restore(r recovery) error {
    current,err:=querySettings()
    if err!=nil { return err }
    if current.URL==r.OwnedURL && current.Flags&proxyAutoURL!=0 && current.Flags&proxyManual==0 {
        if err=writeSettings(r.Previous);err!=nil { return err }
    }
    return clearRecovery()
}

func restoreStaleLocked() error {
    r,err:=readRecovery()
    if errors.Is(err,registry.ErrNotExist) { return nil }
    if err!=nil { return err }
    if r.OwnedURL=="" { return clearRecovery() }
    return restore(r)
}

func RestoreStale() {
    stateMu.Lock()
    defer stateMu.Unlock()
    if active!=nil { return }
    h,err:=getMutex()
    if err!=nil { return }
    defer windows.CloseHandle(h)
    if err=restoreStaleLocked();err!=nil { log.Printf("ThroneMQ PAC recovery: %v",err) }
}

func Start(data []byte) (func(),error) {
    script,skipped,err:=compilePAC(data)
    if skipped!=0 { log.Printf("ThroneMQ browser routing: %d unsupported compound or regex rules skipped",skipped) }
    if err!=nil || script=="" { return nil,err }
    stateMu.Lock()
    defer stateMu.Unlock()
    if active!=nil { return nil,errors.New("browser proxy already active") }
    h,err:=getMutex()
    if err!=nil { return nil,err }
    success:=false
    defer func(){ if !success { windows.CloseHandle(h) } }()
    if err=restoreStaleLocked();err!=nil { return nil,err }
    old,err:=querySettings()
    if err!=nil { return nil,err }
    if old.Flags&(proxyManual|proxyAutoURL)!=0 {
        return nil,errors.New("existing Windows manual proxy or PAC is active; disable it before starting browser routing")
    }
    listener,err:=net.Listen("tcp4","127.0.0.1:0")
    if err!=nil { return nil,err }
    defer func(){ if !success { listener.Close() } }()
    var token [16]byte
    if _,err=rand.Read(token[:]);err!=nil { return nil,err }
    path:="/thronemq-"+hex.EncodeToString(token[:])+".pac"
    url:="http://"+listener.Addr().String()+path
    mux:=http.NewServeMux()
    mux.HandleFunc(path,func(w http.ResponseWriter,r *http.Request){
        if r.Method!="GET" && r.Method!="HEAD" { w.WriteHeader(http.StatusMethodNotAllowed);return }
        w.Header().Set("Content-Type","application/x-ns-proxy-autoconfig")
        w.Header().Set("Cache-Control","no-store")
        _,_=w.Write([]byte(script))
    })
    server:=&http.Server{Handler:mux,ReadHeaderTimeout:5*time.Second,WriteTimeout:5*time.Second,IdleTimeout:15*time.Second,MaxHeaderBytes:8192}
    record:=recovery{Previous:old,OwnedURL:url}
    if err=saveRecovery(record);err!=nil { return nil,err }
    go func(){ _=server.Serve(listener) }()
    if err=writeSettings(proxySettings{Flags:proxyDirect|proxyAutoURL,URL:url});err!=nil {
        _=restore(record)
        _=server.Close()
        return nil,err
    }
    owner:=&browserProxy{server:server,record:record,mutex:h}
    active=owner
    success=true
    log.Printf("ThroneMQ browser domain routing enabled")
    return func(){ release(owner) },nil
}

func release(owner *browserProxy) {
    stateMu.Lock()
    defer stateMu.Unlock()
    if active==nil || (owner!=nil && active!=owner) { return }
    p:=active
    active=nil
    if err:=restore(p.record);err!=nil { log.Printf("ThroneMQ PAC restore: %v",err) }
    _=p.server.Close()
    _=windows.CloseHandle(p.mutex)
}

func Release() { release(nil) }
