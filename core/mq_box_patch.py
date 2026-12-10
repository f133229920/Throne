import sys
from pathlib import Path


def patch(root):
    p = root / "common" / "windivert" / "mq_filter.go"
    p.write_text("""package windivert

func MQOutbound() *Filter {
    f := &Filter{flags: filterFlagOutbound | filterFlagIP | filterFlagIPv6}
    f.add(fieldOutbound, testEQ, argUint32(1))
    f.add(58, testEQ, argUint32(0))
    f.addAny(fieldTCP, testEQ, argUint32(1))
    f.addAny(fieldUDP, testEQ, argUint32(1))
    return f
}
""")
    p = root / "common" / "windivert" / "mq_handle_windows.go"
    p.write_text("""package windivert

import (
    "encoding/binary"
    "golang.org/x/sys/windows"
)

func (h *Handle) MQShutdownRecv() error {
    event, err := windows.CreateEvent(nil, 1, 0, nil)
    if err != nil { return err }
    defer windows.CloseHandle(event)
    var in [ioctlSize]byte
    binary.LittleEndian.PutUint32(in[:4], 1)
    _, err = doIoctl(h.device, ctlCode(fileDeviceNetwork, accessReadWrite, 0x927, methodInDirect), in[:], nil, event)
    if err != nil { _ = windows.CancelIoEx(h.device, nil) }
    return err
}
""")


if __name__ == "__main__":
    patch(Path(sys.argv[1]))
