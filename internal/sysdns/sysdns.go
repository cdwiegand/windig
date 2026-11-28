// Package sysdns discovers the operating system's configured DNS servers.
package sysdns

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
)

// entry is one DNS server address reported by the OS.
type entry struct {
	IP      net.IP
	IfIndex uint32 // used as the zone for IPv6 link-local addresses
}

// isDeprecatedSiteLocal reports whether ip is one of the fec0:0:0:ffff::{1,2,3}
// placeholder resolvers that Windows reports when no IPv6 DNS is configured.
func isDeprecatedSiteLocal(ip net.IP) bool {
	if ip.To4() != nil {
		return false
	}
	ip = ip.To16()
	return ip != nil && ip[0] == 0xfe && ip[1] == 0xc0 &&
		ip[2] == 0 && ip[3] == 0 && ip[4] == 0 && ip[5] == 0 &&
		ip[6] == 0xff && ip[7] == 0xff
}

// collect turns raw entries into a de-duplicated, ordered list of addresses.
func collect(entries []entry) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IP == nil || e.IP.IsUnspecified() || isDeprecatedSiteLocal(e.IP) {
			continue
		}
		s := e.IP.String()
		if e.IP.To4() == nil && e.IP.IsLinkLocalUnicast() && e.IfIndex != 0 {
			s += "%" + strconv.FormatUint(uint64(e.IfIndex), 10)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ParseResolvConf extracts nameserver addresses from resolv.conf content.
func ParseResolvConf(r io.Reader) []string {
	var entries []entry
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		host, _, _ := strings.Cut(f[1], "%")
		if ip := net.ParseIP(host); ip != nil {
			entries = append(entries, entry{IP: ip})
		}
	}
	return collect(entries)
}
