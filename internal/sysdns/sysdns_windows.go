//go:build windows

package sysdns

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	gaaSkipUnicast         = 0x0001
	gaaSkipAnycast         = 0x0002
	gaaSkipMulticast       = 0x0004
	gaaSkipFriendlyName    = 0x0020
	ifTypeSoftwareLoopback = 24
)

// Servers returns the DNS servers configured on all active, non-loopback
// network adapters, in the order Windows reports them.
func Servers() ([]string, error) {
	size := uint32(16 * 1024)
	var first *windows.IpAdapterAddresses
	for attempt := 0; ; attempt++ {
		buf := make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC,
			gaaSkipUnicast|gaaSkipAnycast|gaaSkipMulticast|gaaSkipFriendlyName, 0, first, &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || attempt >= 4 {
			return nil, os.NewSyscallError("GetAdaptersAddresses", err)
		}
	}
	var entries []entry
	for aa := first; aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == ifTypeSoftwareLoopback {
			continue
		}
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			entries = append(entries, entry{IP: d.Address.IP(), IfIndex: aa.Ipv6IfIndex})
		}
	}
	return collect(entries), nil
}
