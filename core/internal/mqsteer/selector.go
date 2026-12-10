package mqsteer

import (
    "encoding/json"
    "fmt"
    "path/filepath"
    "regexp"
    "strings"
)

type stringList []string

func (s *stringList) UnmarshalJSON(b []byte) error {
    var one string
    if json.Unmarshal(b, &one) == nil {
        *s = []string{one}
        return nil
    }
    return json.Unmarshal(b, (*[]string)(s))
}

type rule struct {
    Invert bool       `json:"invert"`
    Names stringList  `json:"process_name"`
    Paths stringList  `json:"process_path"`
    Regex stringList  `json:"process_path_regex"`
    Rules []rule      `json:"rules"`
}

type config struct {
    Inbounds []struct {
        Type string `json:"type"`
        Name string `json:"interface_name"`
        Stack string `json:"stack"`
    } `json:"inbounds"`
    Route struct {
        Rules []rule `json:"rules"`
    } `json:"route"`
}

type selector struct {
    names map[string]bool
    paths map[string]bool
    patterns []*regexp.Regexp
    extra string
}

func selectors(data []byte, extra string) (*selector, error) {
    var c config
    if err := json.Unmarshal(data, &c); err != nil { return nil, err }
    found := false
    for _, in := range c.Inbounds {
        if in.Type == "tun" && in.Name == "thronemq-tun" {
            if in.Stack != "" && in.Stack != "go" { return nil, fmt.Errorf("ThroneMQ requires the go TUN stack") }
            found = true
        }
    }
    if !found { return nil, nil }
    s := &selector{names: map[string]bool{}, paths: map[string]bool{}, extra: normalized(extra)}
    var visit func(rule) error
    visit = func(r rule) error {
        if r.Invert { return nil }
        for _, name := range r.Names {
            if name = strings.ToLower(strings.TrimSpace(name)); name != "" { s.names[name] = true }
        }
        for _, path := range r.Paths {
            if path = normalized(path); path != "" { s.paths[path] = true }
        }
        for _, pattern := range r.Regex {
            re, err := regexp.Compile(pattern)
            if err != nil { return err }
            s.patterns = append(s.patterns, re)
        }
        for _, child := range r.Rules {
            if err := visit(child); err != nil { return err }
        }
        return nil
    }
    for _, r := range c.Route.Rules {
        if err := visit(r); err != nil { return nil, err }
    }
    if len(s.names)+len(s.paths)+len(s.patterns) == 0 { return nil, nil }
    return s, nil
}

func normalized(s string) string {
    return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "/", "\\"))
}

func processBase(s string) string {
    return strings.ToLower(filepath.Base(strings.ReplaceAll(s, "\\", "/")))
}

func (s *selector) matches(paths []string) bool {
    for _, path := range paths {
        switch processBase(path) {
        case "throne.exe", "thronecore.exe", "thronemq.exe", "thronemqcore.exe":
            return false
        }
        if s.extra != "" && normalized(path) == s.extra { return false }
    }
    for _, path := range paths {
        if s.names[processBase(path)] || s.paths[normalized(path)] { return true }
        for _, re := range s.patterns {
            if re.MatchString(path) { return true }
        }
    }
    return false
}
