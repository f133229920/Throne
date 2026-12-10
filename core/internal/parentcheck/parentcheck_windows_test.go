package parentcheck

import (
    "os"
    "os/exec"
    "path/filepath"
    "strings"
    "testing"
)

func TestMQParentCheck(t *testing.T) {
    switch os.Getenv("MQ_PARENT_STAGE") {
    case "child":
        CheckParentProcess()
        return
    case "parent":
        cmd := exec.Command(os.Getenv("MQ_PARENT_CHILD"), "-test.run=^TestMQParentCheck$")
        cmd.Env = append(os.Environ(), "MQ_PARENT_STAGE=child")
        out, err := cmd.CombinedOutput()
        if err != nil { t.Fatalf("%v: %s", err, out) }
        return
    }
    exe, err := os.Executable()
    if err != nil { t.Fatal(err) }
    data, err := os.ReadFile(exe)
    if err != nil { t.Fatal(err) }
    dir := t.TempDir()
    child := filepath.Join(dir, "ThroneMQCore.exe")
    if err = os.WriteFile(child, data, 0755); err != nil { t.Fatal(err) }
    other := filepath.Join(t.TempDir(), "ThroneMQ.exe")
    cases := []struct { parent string; valid bool }{
        {filepath.Join(dir, "ThroneMQ.exe"), true},
        {filepath.Join(dir, "Throne.exe"), false},
        {other, false},
    }
    for _, tc := range cases {
        if err = os.WriteFile(tc.parent, data, 0755); err != nil { t.Fatal(err) }
        cmd := exec.Command(tc.parent, "-test.run=^TestMQParentCheck$")
        cmd.Env = append(os.Environ(), "MQ_PARENT_STAGE=parent", "MQ_PARENT_CHILD="+child)
        out, err := cmd.CombinedOutput()
        if tc.valid && err != nil { t.Fatalf("valid parent rejected: %v: %s", err, out) }
        if !tc.valid && (err == nil || !strings.Contains(string(out), "parent check failed")) { t.Fatalf("invalid parent not rejected: %s: %v: %s", tc.parent, err, out) }
    }
}
