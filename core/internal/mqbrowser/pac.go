package mqbrowser

import (
    "encoding/json"
    "fmt"
    "net"
    "regexp"
    "sort"
    "strconv"
    "strings"
)

type stringsJSON []string

func (s *stringsJSON) UnmarshalJSON(b []byte) error {
    var v string
    if json.Unmarshal(b, &v) == nil {
        *s = []string{v}
        return nil
    }
    return json.Unmarshal(b, (*[]string)(s))
}

type domainRule struct {
    Exact stringsJSON `json:"domain"`
    Suffix stringsJSON `json:"domain_suffix"`
    Keyword stringsJSON `json:"domain_keyword"`
    Regex stringsJSON `json:"domain_regex"`
    Invert bool `json:"invert"`
    Type string `json:"type"`
    Action string `json:"action"`
}

type pacConfig struct {
    Inbounds []struct {
        Type string `json:"type"`
        Name string `json:"interface_name"`
        Listen string `json:"listen"`
        Port int `json:"listen_port"`
        Users []json.RawMessage `json:"users"`
    } `json:"inbounds"`
    Route struct {
        Rules []json.RawMessage `json:"rules"`
    } `json:"route"`
}

type regexRule struct {
    Pattern string `json:"pattern"`
    Flags string `json:"flags"`
}

type domains struct {
    Exact []string `json:"exact"`
    Suffix []string `json:"suffix"`
    Keyword []string `json:"keyword"`
    Regex []regexRule `json:"regex"`
}

func normalizeDomain(s string) string {
    return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

func unique(v []string) []string {
    seen := map[string]bool{}
    out := make([]string, 0, len(v))
    for _, s := range v {
        if s = normalizeDomain(s); s != "" && s != "." && !seen[s] {
            seen[s] = true
            out = append(out, s)
        }
    }
    sort.Strings(out)
    return out
}

func browserRegex(p string) (regexRule, bool) {
    if _, err := regexp.Compile(p); err != nil { return regexRule{}, false }
    flags := ""
    if strings.HasPrefix(p, "(?i)") {
        flags = "i"
        p = strings.TrimPrefix(p, "(?i)")
    }
    for _, part := range []string{`\p`, `\P`, `\A`, `\z`, `\Q`, `\E`, `[[:`} {
        if strings.Contains(p, part) { return regexRule{}, false }
    }
    if strings.Contains(strings.ReplaceAll(p, "(?:", ""), "(?") { return regexRule{}, false }
    return regexRule{Pattern:p, Flags:flags}, true
}

func compilePAC(data []byte) (string, int, error) {
    var c pacConfig
    if err := json.Unmarshal(data, &c); err != nil { return "", 0, err }
    hasTun := false
    proxy := ""
    for _, in := range c.Inbounds {
        if in.Type == "tun" && in.Name == "thronemq-tun" { hasTun = true }
        if in.Type == "mixed" && in.Port > 0 && in.Port <= 65535 && len(in.Users) == 0 {
            host := in.Listen
            if host == "" || host == "0.0.0.0" { host = "127.0.0.1" }
            if host == "::" { host = "::1" }
            if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
                proxy = "PROXY "+net.JoinHostPort(host, strconv.Itoa(in.Port))
            }
        }
    }
    if !hasTun { return "", 0, nil }

    d := domains{Regex: []regexRule{}}
    skipped := 0
    for _, raw := range c.Route.Rules {
        var r domainRule
        if err := json.Unmarshal(raw, &r); err != nil { return "", 0, err }
        if len(r.Exact)+len(r.Suffix)+len(r.Keyword)+len(r.Regex) == 0 { continue }
        if r.Invert || (r.Type != "" && r.Type != "default") || (r.Action != "" && r.Action != "route" && r.Action != "reject") {
            skipped++
            continue
        }
        var keys map[string]json.RawMessage
        if err := json.Unmarshal(raw, &keys); err != nil { return "", 0, err }
        pure := true
        for key := range keys {
            switch key {
            case "domain", "domain_suffix", "domain_keyword", "domain_regex", "type", "invert", "action", "outbound":
            default:
                pure = false
            }
        }
        if !pure { skipped++; continue }
        d.Exact = append(d.Exact, r.Exact...)
        d.Suffix = append(d.Suffix, r.Suffix...)
        d.Keyword = append(d.Keyword, r.Keyword...)
        for _, pattern := range r.Regex {
            if re, ok := browserRegex(pattern); ok {
                d.Regex = append(d.Regex, re)
            } else { skipped++ }
        }
    }
    d.Exact, d.Suffix, d.Keyword = unique(d.Exact), unique(d.Suffix), unique(d.Keyword)
    if len(d.Exact)+len(d.Suffix)+len(d.Keyword)+len(d.Regex)==0 { return "", skipped, nil }
    if proxy == "" { return "", skipped, fmt.Errorf("browser routing requires an unauthenticated loopback mixed inbound") }
    payload, err := json.Marshal(d)
    if err != nil { return "", skipped, err }
    proxyJSON, _ := json.Marshal(proxy)
    return "var rules = "+string(payload)+";\nvar mqProxy = "+string(proxyJSON)+";\n"+`function FindProxyForURL(url, host) {
    host = host.toLowerCase().replace(/\.$/, "");
    var i, s;
    for (i = 0; i < rules.exact.length; i++) {
        if (host === rules.exact[i]) return mqProxy;
    }
    for (i = 0; i < rules.suffix.length; i++) {
        s = rules.suffix[i];
        if (s.charAt(0) === ".") {
            if (host.length > s.length && host.slice(-s.length) === s) return mqProxy;
        } else if (host === s || host.slice(-(s.length + 1)) === "." + s) {
            return mqProxy;
        }
    }
    for (i = 0; i < rules.keyword.length; i++) {
        if (host.indexOf(rules.keyword[i]) !== -1) return mqProxy;
    }
    for (i = 0; i < rules.regex.length; i++) {
        try {
            if (new RegExp(rules.regex[i].pattern, rules.regex[i].flags).test(host)) return mqProxy;
        } catch (e) {}
    }
    return "DIRECT";
}
`, skipped, nil
}
