package mqbrowser

import (
    "io"
    "net/http"
    "strings"
    "testing"
    "time"
    "unsafe"
)

func TestWininetLayout(t *testing.T) {
    size := uintptr(12)
    listSize := uintptr(20)
    if unsafe.Sizeof(uintptr(0))==8 { size=16; listSize=32 }
    if unsafe.Sizeof(connOption{})!=size || unsafe.Sizeof(connOptions{})!=listSize {
        t.Fatalf("WinINet structures: option=%d list=%d",unsafe.Sizeof(connOption{}),unsafe.Sizeof(connOptions{}))
    }
}

func TestWindowsPACLifecycle(t *testing.T) {
    old,err:=querySettings()
    if err!=nil { t.Fatal(err) }
    if old.Flags&(proxyManual|proxyAutoURL)!=0 { t.Skip("existing proxy must not be changed") }
    stop,err:=Start([]byte(sample))
    if err!=nil { t.Fatal(err) }
    if stop==nil { t.Fatal("PAC not started") }
    defer stop()
    actual,err:=querySettings()
    if err!=nil || actual.Flags&proxyAutoURL==0 || !strings.HasPrefix(actual.URL,"http://127.0.0.1:") { t.Fatalf("PAC not applied: %#v %v",actual,err) }
    client:=&http.Client{Timeout:5*time.Second,Transport:&http.Transport{Proxy:nil}}
    response,err:=client.Get(actual.URL)
    if err!=nil { t.Fatal(err) }
    body,err:=io.ReadAll(response.Body)
    response.Body.Close()
    if err!=nil || response.StatusCode!=200 || !strings.Contains(string(body),"gemini.google.com") || !strings.Contains(string(body),"DIRECT") { t.Fatal("PAC HTTP response invalid") }
    stop()
    after,err:=querySettings()
    if err!=nil||after!=old { t.Fatalf("settings not restored: got %#v want %#v: %v",after,old,err) }
}
