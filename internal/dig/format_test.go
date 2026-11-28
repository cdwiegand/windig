package dig

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestFormatRRAlignment(t *testing.T) {
	o := DefaultOptions()
	tests := []struct {
		rr   string
		want string
	}{
		{"google.com. 300 IN A 142.250.80.46", "google.com.\t\t300\tIN\tA\t142.250.80.46"},
		{"a.very.long.subdomain.example.com. 60 IN A 192.0.2.1", "a.very.long.subdomain.example.com.\t60\tIN\tA\t192.0.2.1"},
		{"example.com. 86400 IN MX 10 mail.example.com.", "example.com.\t\t86400\tIN\tMX\t10 mail.example.com."},
	}
	for _, tt := range tests {
		if got := formatRR(mustRR(tt.rr), &o); got != tt.want {
			t.Errorf("formatRR(%q)\n got %q\nwant %q", tt.rr, got, tt.want)
		}
	}
}

func TestFormatRRToggles(t *testing.T) {
	rr := mustRR("example.com. 5400 IN A 192.0.2.1")
	o := DefaultOptions()
	o.TTLID = false
	if got := formatRR(rr, &o); got != "example.com.\t\tIN\tA\t192.0.2.1" {
		t.Errorf("+nottlid: %q", got)
	}
	o = DefaultOptions()
	o.ClassID = false
	if got := formatRR(rr, &o); got != "example.com.\t\t5400\tA\t192.0.2.1" {
		t.Errorf("+noclass: %q", got)
	}
	o = DefaultOptions()
	o.TTLUnits = true
	if got := formatRR(rr, &o); got != "example.com.\t\t1h30m\tIN\tA\t192.0.2.1" {
		t.Errorf("+ttlunits: %q", got)
	}
}

func TestFormatQuestion(t *testing.T) {
	o := DefaultOptions()
	q := dns.Question{Name: "google.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	if got := formatQuestion(q, &o); got != ";google.com.\t\t\tIN\tA" {
		t.Errorf("formatQuestion = %q", got)
	}
	o.TTLID, o.ClassID = false, false
	if got := formatQuestion(q, &o); got != ";google.com.\t\tA" {
		t.Errorf("formatQuestion no ttl/class = %q", got)
	}
}

func TestTTLUnits(t *testing.T) {
	tests := map[uint32]string{0: "0", 59: "59s", 60: "1m", 3600: "1h", 86400: "1d", 604800: "1w", 694861: "1w1d1h1m1s"}
	for in, want := range tests {
		if got := ttlUnits(in); got != want {
			t.Errorf("ttlUnits(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestRdata(t *testing.T) {
	if got := rdata(mustRR(`example.com. 60 IN TXT "hello world"`)); got != `"hello world"` {
		t.Errorf("rdata TXT = %q", got)
	}
	if got := rdata(mustRR("example.com. 60 IN MX 10 mx.example.com.")); got != "10 mx.example.com." {
		t.Errorf("rdata MX = %q", got)
	}
}

func TestFlagsAndCodes(t *testing.T) {
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true, Authoritative: true, Truncated: true, RecursionDesired: true,
		RecursionAvailable: true, AuthenticatedData: true, CheckingDisabled: true}}
	if got := flagString(m); got != "qr aa tc rd ra ad cd" {
		t.Errorf("flagString = %q", got)
	}
	if rcodeString(dns.RcodeNameError) != "NXDOMAIN" || rcodeString(3999) != "RESERVED3999" {
		t.Error("rcodeString wrong")
	}
	if opcodeString(dns.OpcodeQuery) != "QUERY" || opcodeString(15) != "RESERVED15" {
		t.Error("opcodeString wrong")
	}
}

func TestPrinterMessage(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Id = 1234
	m.Response = true
	m.Answer = []dns.RR{mustRR("example.com. 300 IN A 192.0.2.1")}
	m.Ns = []dns.RR{mustRR("example.com. 300 IN NS ns.example.com.")}
	m.Extra = []dns.RR{mustRR("ns.example.com. 300 IN A 192.0.2.53")}
	opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	opt.SetUDPSize(1232)
	opt.SetDo()
	opt.Option = []dns.EDNS0{
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "6e73310a"},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: "zz"},
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"},
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 0, Address: []byte{192, 0, 2, 0}},
		&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked},
		&dns.EDNS0_EDE{InfoCode: 999, ExtraText: "custom"},
		&dns.EDNS0_PADDING{Padding: make([]byte, 5)},
		&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}},
	}
	m.Extra = append(m.Extra, opt)
	m.Extra = append(m.Extra, &dns.TSIG{Hdr: dns.RR_Header{Name: "key.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY}, Algorithm: dns.HmacSHA256, MAC: "00", OrigId: 1234})

	var buf bytes.Buffer
	o := DefaultOptions()
	p := &printer{w: &buf, o: &o}
	p.message(m, false)
	out := buf.String()
	for _, want := range []string{
		";; Got answer:\n",
		";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234\n",
		";; flags: qr rd; QUERY: 1, ANSWER: 1, AUTHORITY: 1, ADDITIONAL: 3\n",
		";; WARNING: recursion requested but not available\n",
		";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags: do; udp: 1232\n",
		"; NSID: 6e 73 31 0a (\"ns1.\")\n",
		"; NSID: zz\n",
		"; COOKIE: 0102030405060708\n",
		"; CLIENT-SUBNET: 192.0.2.0/24/0\n",
		"; EDE: 15 (Blocked)\n",
		"; EDE: 999 (Unknown): (custom)\n",
		"; PAD: (5 bytes)\n",
		"; OPT=65001: 01 (\".\")\n",
		";; QUESTION SECTION:\n;example.com.\t\t\tIN\tA\n\n",
		";; ANSWER SECTION:\nexample.com.\t\t300\tIN\tA\t192.0.2.1\n\n",
		";; AUTHORITY SECTION:\n",
		";; ADDITIONAL SECTION:\nns.example.com.\t\t300\tIN\tA\t192.0.2.53\n\n",
		";; TSIG PSEUDOSECTION:\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n--- output ---\n%s", want, out)
		}
	}

	// +nocomments drops headers and blank separators.
	buf.Reset()
	o.Comments = false
	p.message(m, false)
	if strings.Contains(buf.String(), ";;") || strings.Contains(buf.String(), "\n\n") {
		t.Errorf("+nocomments output still has comments:\n%s", buf.String())
	}

	// Sending layout and empty flags.
	buf.Reset()
	o = DefaultOptions()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.RecursionDesired = false
	p.message(q, true)
	if !strings.Contains(buf.String(), ";; Sending:\n") || !strings.Contains(buf.String(), ";; flags:; QUERY: 1") {
		t.Errorf("sending output wrong:\n%s", buf.String())
	}
}

func TestPrinterStatsAndShort(t *testing.T) {
	var buf bytes.Buffer
	o := DefaultOptions()
	p := &printer{w: &buf, o: &o}
	p.stats(12*time.Millisecond, server{ip: "192.0.2.53", name: "ns.example"}, 53, TCP, fixedNow, 56)
	want := ";; Query time: 12 msec\n;; SERVER: 192.0.2.53#53(ns.example) (TCP)\n;; WHEN: Fri Nov 27 10:00:00 UTC 2026\n;; MSG SIZE  rcvd: 56\n\n"
	if buf.String() != want {
		t.Errorf("stats\n got %q\nwant %q", buf.String(), want)
	}
	if queryTime(1500*time.Microsecond, true) != "1500 usec" {
		t.Error("microsecond query time wrong")
	}

	buf.Reset()
	m := new(dns.Msg)
	m.Answer = []dns.RR{mustRR("example.com. 60 IN A 192.0.2.1"), mustRR("example.com. 60 IN A 192.0.2.2")}
	o.Identify = true
	p.short(m, server{ip: "192.0.2.53"}, 7*time.Millisecond)
	if buf.String() != "192.0.2.1 from server 192.0.2.53 in 7 ms.\n192.0.2.2 from server 192.0.2.53 in 7 ms.\n" {
		t.Errorf("short identify = %q", buf.String())
	}
}

func TestHelpers(t *testing.T) {
	if spacedHex([]byte{0xde, 0xad}) != "de ad" {
		t.Error("spacedHex")
	}
	if printableASCII([]byte("a\x00b")) != "a.b" {
		t.Error("printableASCII")
	}
	if msgSize(new(dns.Msg)) != 12 {
		t.Error("msgSize of empty message should be 12")
	}
}
