package sysdns

import (
	"net"
	"reflect"
	"strings"
	"testing"
)

func TestCollect(t *testing.T) {
	got := collect([]entry{
		{IP: net.ParseIP("192.0.2.53")},
		{IP: net.ParseIP("192.0.2.53")}, // duplicate
		{IP: nil},
		{IP: net.ParseIP("0.0.0.0")},
		{IP: net.ParseIP("fec0:0:0:ffff::1")}, // Windows placeholder
		{IP: net.ParseIP("fec0:0:0:ffff::2")},
		{IP: net.ParseIP("fe80::1"), IfIndex: 12},
		{IP: net.ParseIP("fe80::2")}, // link-local without an interface index
		{IP: net.ParseIP("2001:db8::53"), IfIndex: 12},
	})
	want := []string{"192.0.2.53", "fe80::1%12", "fe80::2", "2001:db8::53"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("collect = %v, want %v", got, want)
	}
}

func TestIsDeprecatedSiteLocal(t *testing.T) {
	for ip, want := range map[string]bool{
		"fec0:0:0:ffff::3": true,
		"fec0::1":          false,
		"2001:db8::1":      false,
		"10.0.0.1":         false,
	} {
		if got := isDeprecatedSiteLocal(net.ParseIP(ip)); got != want {
			t.Errorf("isDeprecatedSiteLocal(%s) = %v", ip, got)
		}
	}
}

func TestParseResolvConf(t *testing.T) {
	conf := `# generated
search example.com
nameserver 192.0.2.1
nameserver   2001:db8::1
nameserver fe80::1%eth0
nameserver not-an-ip
options edns0
nameserver
`
	got := ParseResolvConf(strings.NewReader(conf))
	want := []string{"192.0.2.1", "2001:db8::1", "fe80::1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseResolvConf = %v, want %v", got, want)
	}
}

func TestServers(t *testing.T) {
	servers, err := Servers()
	if err != nil {
		t.Skipf("system resolver configuration unavailable: %v", err)
	}
	for _, s := range servers {
		host, _, _ := strings.Cut(s, "%")
		if net.ParseIP(host) == nil {
			t.Errorf("Servers returned non-IP %q", s)
		}
	}
	t.Logf("system DNS servers: %v", servers)
}
