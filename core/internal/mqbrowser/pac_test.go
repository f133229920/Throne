package mqbrowser

import (
    "encoding/json"
    "os/exec"
    "strings"
    "testing"
)

const sample = `{
 "inbounds":[{"type":"tun","interface_name":"thronemq-tun"},{"type":"mixed","listen":"127.0.0.1","listen_port":3080}],
 "route":{"rules":[
 {"action":"route","outbound":"proxy","domain":"gemini.google.com"},
 {"action":"route","outbound":"proxy","domain_suffix":["antigravity.google",".sub.example.org"]},
 {"action":"route","outbound":"proxy","domain_keyword":"special-key"},
 {"action":"route","outbound":"proxy","domain_regex":"^api[0-9]+\\.example\\.com$"},
 {"action":"route","outbound":"proxy","domain_suffix":"compound.example","process_name":"app.exe"},
 {"action":"route","outbound":"proxy","invert":true,"domain_suffix":"inverted.example"},
 {"action":"route","outbound":"proxy","process_name":"agy.exe"}
 ]}}`

func TestPACDomainSelection(t *testing.T) {
    script, skipped, err := compilePAC([]byte(sample))
    if err != nil || skipped!=2 || script=="" { t.Fatalf("PAC: skipped=%d err=%v",skipped,err) }
    cases := map[string]string{
        "gemini.google.com":"PROXY 127.0.0.1:3080",
        "GEMINI.GOOGLE.COM.":"PROXY 127.0.0.1:3080",
        "antigravity.google":"PROXY 127.0.0.1:3080",
        "api.antigravity.google":"PROXY 127.0.0.1:3080",
        "x.sub.example.org":"PROXY 127.0.0.1:3080",
        "special-key.example":"PROXY 127.0.0.1:3080",
        "api32.example.com":"PROXY 127.0.0.1:3080",
        "sub.example.org":"DIRECT",
        "notantigravity.google":"DIRECT",
        "antigravity.google.example.org":"DIRECT",
        "www.google.com":"DIRECT",
        "youtube.com":"DIRECT",
        "compound.example":"DIRECT",
        "inverted.example":"DIRECT",
        "sub.gemini.google.com":"DIRECT",
    }
    node,err:=exec.LookPath("node")
    if err!=nil { t.Fatal("node is required to validate PAC") }
    data,_:=json.Marshal(cases)
    js:=script+"\nvar cases = "+string(data)+";\n"+`
    for (var host in cases) {
        var actual = FindProxyForURL("https://" + host + "/",host);
        if (actual !== cases[host]) throw Error(host + ": " + actual + " != " + cases[host]);
    }`
    if out,err:=exec.Command(node,"-e",js).CombinedOutput();err!=nil { t.Fatalf("%v: %s",err,out) }
}

func TestPACRequiresLocalMixed(t *testing.T) {
    invalid:=strings.Replace(sample,"127.0.0.1","192.0.2.1",1)
    if script,_,err:=compilePAC([]byte(invalid));err==nil||script!="" { t.Fatal("nonlocal proxy accepted") }
    original:=strings.Replace(sample,"thronemq-tun","throne-tun",1)
    if script,_,err:=compilePAC([]byte(original));err!=nil||script!="" { t.Fatal("ordinary TUN changed") }
    onlyProcess:=`{"inbounds":[{"type":"tun","interface_name":"thronemq-tun"}],"route":{"rules":[{"process_name":"agy.exe","outbound":"proxy"}]}}`
    if script,_,err:=compilePAC([]byte(onlyProcess));err!=nil||script!="" { t.Fatal("process-only profile changed") }
}
