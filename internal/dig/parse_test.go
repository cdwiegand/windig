package dig

import (
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mustParse(t *testing.T, args ...string) *Config {
	t.Helper()
	cfg, err := Parse(args)
	if err != nil {
		t.Fatalf("Parse(%q): %v", args, err)
	}
	return cfg
}

func TestParseDefaults(t *testing.T) {
	cfg := mustParse(t)
	if len(cfg.Queries) != 1 {
		t.Fatalf("got %d queries", len(cfg.Queries))
	}
	q := cfg.Queries[0]
	if q.Name != "." || q.Type != dns.TypeNS || q.Class != dns.ClassINET {
		t.Errorf("default query = %s %d %d, want . NS IN", q.Name, q.Type, q.Class)
	}
	if q.Opts != DefaultOptions() {
		t.Errorf("default options changed: %+v", q.Opts)
	}
}

func TestParseNameTypeClass(t *testing.T) {
	tests := []struct {
		args       []string
		name       string
		qtype      uint16
		qclass     uint16
		numQueries int
	}{
		{[]string{"example.com"}, "example.com.", dns.TypeA, dns.ClassINET, 1},
		{[]string{"example.com", "MX"}, "example.com.", dns.TypeMX, dns.ClassINET, 1},
		{[]string{"mx", "example.com"}, "example.com.", dns.TypeMX, dns.ClassINET, 1},
		{[]string{"example.com", "txt", "ch"}, "example.com.", dns.TypeTXT, dns.ClassCHAOS, 1},
		{[]string{"-t", "aaaa", "example.com"}, "example.com.", dns.TypeAAAA, dns.ClassINET, 1},
		{[]string{"-tSOA", "-cIN", "-q", "mx"}, "mx.", dns.TypeSOA, dns.ClassINET, 1},
		{[]string{"example.com", "TYPE65"}, "example.com.", 65, dns.ClassINET, 1},
		{[]string{"example.com", "CLASS3"}, "example.com.", dns.TypeA, dns.ClassCHAOS, 1},
		{[]string{"example.com", "a", "mx"}, "example.com.", dns.TypeA, dns.ClassINET, 2},
		{[]string{"-x", "192.0.2.1"}, "1.2.0.192.in-addr.arpa.", dns.TypePTR, dns.ClassINET, 1},
		{[]string{"-x", "2001:db8::1"}, "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", dns.TypePTR, dns.ClassINET, 1},
	}
	for _, tt := range tests {
		cfg := mustParse(t, tt.args...)
		if len(cfg.Queries) != tt.numQueries {
			t.Errorf("%q: got %d queries, want %d", tt.args, len(cfg.Queries), tt.numQueries)
			continue
		}
		q := cfg.Queries[0]
		if q.Name != tt.name || q.Type != tt.qtype || q.Class != tt.qclass {
			t.Errorf("%q: got %s/%d/%d, want %s/%d/%d", tt.args, q.Name, q.Type, q.Class, tt.name, tt.qtype, tt.qclass)
		}
	}
}

func TestParseIXFR(t *testing.T) {
	q := mustParse(t, "example.com", "ixfr=2026010101").Queries[0]
	if q.Type != dns.TypeIXFR || q.IXFRSerial != 2026010101 {
		t.Errorf("got type %d serial %d", q.Type, q.IXFRSerial)
	}
}

func TestParseMultipleQueriesGlobalVsLocal(t *testing.T) {
	cfg := mustParse(t, "+short", "@192.0.2.53", "a.example", "+tcp", "b.example", "mx", "@192.0.2.54", "+noshort")
	if len(cfg.Queries) != 2 {
		t.Fatalf("got %d queries", len(cfg.Queries))
	}
	a, b := cfg.Queries[0], cfg.Queries[1]
	if !a.Opts.Short || a.Opts.Transport != TCP || a.Server != "192.0.2.53" {
		t.Errorf("first query: short=%v transport=%v server=%q", a.Opts.Short, a.Opts.Transport, a.Server)
	}
	if b.Opts.Short || b.Opts.Transport != UDP || b.Server != "192.0.2.54" || b.Type != dns.TypeMX {
		t.Errorf("second query: short=%v transport=%v server=%q type=%d", b.Opts.Short, b.Opts.Transport, b.Server, b.Type)
	}
	if !cfg.global.Short || cfg.globalServer != "192.0.2.53" {
		t.Errorf("global options not recorded: %+v %q", cfg.global.Short, cfg.globalServer)
	}
	if got := strings.Join(a.Args, " "); !strings.Contains(got, "a.example") {
		t.Errorf("Args = %q", got)
	}
}

func TestParseFlags(t *testing.T) {
	cfg := mustParse(t, "-4", "-u", "-m", "-i", "-p", "5353", "-b", "127.0.0.1#5000", "-f", "batch.txt", "-k", "key.conf", "-r", "-h", "-v", "x.example")
	o := cfg.Queries[0].Opts
	if !o.IPv4Only || o.IPv6Only || !o.Microseconds || o.Port != 5353 || o.SourceAddr != "127.0.0.1#5000" {
		t.Errorf("flags not applied: %+v", o)
	}
	if cfg.BatchFile != "batch.txt" || cfg.KeyFile != "key.conf" || !cfg.NoDigrc || !cfg.Help || !cfg.Version {
		t.Errorf("config flags not applied: %+v", cfg)
	}
	if o := mustParse(t, "-6", "x").Queries[0].Opts; !o.IPv6Only || o.IPv4Only {
		t.Errorf("-6 not applied")
	}
}

func TestParseBatchWithoutNameAddsNoDefault(t *testing.T) {
	cfg := mustParse(t, "-f", "batch.txt")
	if len(cfg.Queries) != 0 {
		t.Errorf("got %d queries, want 0", len(cfg.Queries))
	}
}

func TestParseQueryOptions(t *testing.T) {
	check := func(args []string, f func(o Options) bool) {
		t.Helper()
		cfg, err := Parse(append(args, "x.example"))
		if err != nil {
			t.Errorf("%q: %v", args, err)
			return
		}
		if !f(cfg.Queries[0].Opts) {
			t.Errorf("%q: options not as expected: %+v", args, cfg.Queries[0].Opts)
		}
	}
	check([]string{"+aaflag"}, func(o Options) bool { return o.AA })
	check([]string{"+aa"}, func(o Options) bool { return o.AA })
	check([]string{"+noad"}, func(o Options) bool { return !o.AD })
	check([]string{"+cd"}, func(o Options) bool { return o.CD })
	check([]string{"+noall", "+answer"}, func(o Options) bool {
		return !o.Cmd && !o.Comments && !o.Question && o.Answer && !o.Authority && !o.Additional && !o.Stats
	})
	check([]string{"+noquestion", "+noauthority", "+noadditional", "+nocmd", "+nocomments", "+nostats"}, func(o Options) bool {
		return !o.Question && !o.Authority && !o.Additional && !o.Cmd && !o.Comments && !o.Stats
	})
	check([]string{"+noedns", "+bufsize=4096"}, func(o Options) bool { return o.EDNS == 0 && o.BufSize == 4096 })
	check([]string{"+noedns", "+dnssec"}, func(o Options) bool { return o.EDNS == 0 && o.DNSSEC })
	check([]string{"+do"}, func(o Options) bool { return o.DNSSEC })
	check([]string{"+edns=1"}, func(o Options) bool { return o.EDNS == 1 })
	check([]string{"+noedns"}, func(o Options) bool { return o.EDNS == -1 })
	check([]string{"+noedns", "+nsid"}, func(o Options) bool { return o.NSID && o.EDNS == 0 })
	check([]string{"+noedns", "+cookie"}, func(o Options) bool { return o.Cookie && o.CookieValue == "" && o.EDNS == 0 })
	check([]string{"+cookie=0102030405060708"}, func(o Options) bool { return o.Cookie && o.CookieValue == "0102030405060708" })
	check([]string{"+cookie", "+nocookie"}, func(o Options) bool { return !o.Cookie })
	check([]string{"+nofail"}, func(o Options) bool { return !o.FailOnServfail })
	check([]string{"+https"}, func(o Options) bool { return o.Transport == HTTPS && o.HTTPSPath == "/dns-query" && !o.HTTPSGet })
	check([]string{"+https=/Custom-Path"}, func(o Options) bool { return o.Transport == HTTPS && o.HTTPSPath == "/Custom-Path" })
	check([]string{"+https-get"}, func(o Options) bool { return o.Transport == HTTPS && o.HTTPSGet })
	check([]string{"+https", "+nohttps"}, func(o Options) bool { return o.Transport == UDP })
	check([]string{"+identify", "+ignore", "+qr", "+trace", "+ttlunits"}, func(o Options) bool {
		return o.Identify && o.Ignore && o.QR && o.Trace && o.TTLUnits
	})
	check([]string{"+norec"}, func(o Options) bool { return !o.Recurse })
	check([]string{"+norecurse"}, func(o Options) bool { return !o.Recurse })
	check([]string{"+retry=0"}, func(o Options) bool { return o.Tries == 1 })
	check([]string{"+tries=7"}, func(o Options) bool { return o.Tries == 7 })
	check([]string{"+time=2"}, func(o Options) bool { return o.Timeout == 2*time.Second })
	check([]string{"+short"}, func(o Options) bool { return o.Short })
	check([]string{"+subnet=192.0.2.0/24"}, func(o Options) bool { return o.Subnet == "192.0.2.0/24" })
	check([]string{"+subnet=192.0.2.0/24", "+nosubnet"}, func(o Options) bool { return o.Subnet == "" })
	check([]string{"+tcp"}, func(o Options) bool { return o.Transport == TCP })
	check([]string{"+vc", "+novc"}, func(o Options) bool { return o.Transport == UDP })
	check([]string{"+tls"}, func(o Options) bool { return o.Transport == TLS && !o.TLSVerify })
	check([]string{"+tls", "+notls"}, func(o Options) bool { return o.Transport == UDP })
	check([]string{"+tls-ca"}, func(o Options) bool { return o.Transport == TLS && o.TLSVerify && o.TLSCAFile == "" })
	check([]string{"+tls-ca=C:\\Certs\\CA.pem"}, func(o Options) bool { return o.TLSCAFile == `C:\Certs\CA.pem` })
	check([]string{"+tls-ca", "+notls-ca"}, func(o Options) bool { return !o.TLSVerify })
	check([]string{"+https", "+tls-hostname=dns.google"}, func(o Options) bool {
		return o.Transport == HTTPS && o.TLSVerify && o.TLSHostname == "dns.google"
	})
	check([]string{"+tls-hostname=a", "+notls-hostname"}, func(o Options) bool { return o.TLSHostname == "" })
	check([]string{"+nottlid", "+noclass"}, func(o Options) bool { return !o.TTLID && !o.ClassID })
	// unique prefixes
	check([]string{"+sho"}, func(o Options) bool { return o.Short })
	check([]string{"+noaddit"}, func(o Options) bool { return !o.Additional })
	check([]string{"+SHORT"}, func(o Options) bool { return o.Short })
}

func TestParseErrors(t *testing.T) {
	bad := [][]string{
		{"+bogus"},
		{"+s"},         // ambiguous
		{"+short=1"},   // takes no value
		{"+time"},      // needs value
		{"+time=0"},    // out of range
		{"+notime"},    // needs value
		{"+tries=x"},   // not a number
		{"+edns=300"},  // out of range
		{"+cookie=zz"}, // bad hex
		{"+subnet"},    // needs value
		{"+subnet=nope"},
		{"+subnet=192.0.2.0/40"},
		{"+https=nopath"},
		{"+tls-hostname"},
		{"-t"},
		{"-t", "BOGUS"},
		{"-c", "BOGUS"},
		{"-p", "70000"},
		{"-p", "x"},
		{"-x", "not-an-ip"},
		{"-b", "nope"},
		{"-b", "127.0.0.1#x"},
		{"-y", "only-one-part"},
		{"-y", "hmac-bogus:name:c2VjcmV0"},
		{"-y", "name:!!notbase64"},
		{"-z"},
		{"-4x"},
		{"@"},
		{"bad..name"},
	}
	for _, args := range bad {
		if _, err := Parse(args); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", args)
		}
	}
}

func TestParseTSIG(t *testing.T) {
	k, err := parseTSIG("mykey:c2VjcmV0")
	if err != nil || k.Name != "mykey." || k.Algorithm != dns.HmacSHA256 || k.Secret != "c2VjcmV0" {
		t.Errorf("parseTSIG default = %+v, %v", k, err)
	}
	k, err = parseTSIG("hmac-sha512:MyKey:c2VjcmV0")
	if err != nil || k.Name != "mykey." || k.Algorithm != dns.HmacSHA512 {
		t.Errorf("parseTSIG sha512 = %+v, %v", k, err)
	}
	if _, err := newTSIGKey("hmac-sha256", "", "c2VjcmV0"); err == nil {
		t.Error("empty name accepted")
	}
	if _, err := newTSIGKey("hmac-sha256", "k", ""); err == nil {
		t.Error("empty secret accepted")
	}
}

func TestParseKeyFile(t *testing.T) {
	data := []byte(`key "transfer-key" {
	algorithm hmac-sha384;
	secret "c2VjcmV0c2VjcmV0";
};`)
	k, err := parseKeyFile(data)
	if err != nil || k.Name != "transfer-key." || k.Algorithm != dns.HmacSHA384 || k.Secret != "c2VjcmV0c2VjcmV0" {
		t.Errorf("parseKeyFile = %+v, %v", k, err)
	}
	if _, err := parseKeyFile([]byte("garbage")); err == nil {
		t.Error("garbage key file accepted")
	}
}

func TestParseSubnet(t *testing.T) {
	tests := []struct {
		in     string
		family uint16
		mask   uint8
		addr   string
	}{
		{"192.0.2.77/24", 1, 24, "192.0.2.0"},
		{"192.0.2.77", 1, 32, "192.0.2.77"},
		{"0", 1, 0, "0.0.0.0"},
		{"2001:db8::1/48", 2, 48, "2001:db8::"},
	}
	for _, tt := range tests {
		e, err := parseSubnet(tt.in)
		if err != nil {
			t.Errorf("parseSubnet(%q): %v", tt.in, err)
			continue
		}
		if e.Family != tt.family || e.SourceNetmask != tt.mask || e.Address.String() != tt.addr {
			t.Errorf("parseSubnet(%q) = %d %d %s", tt.in, e.Family, e.SourceNetmask, e.Address)
		}
	}
	if _, err := parseSubnet("192.0.2.0/x"); err == nil {
		t.Error("bad prefix accepted")
	}
}

func TestParseSourceAddr(t *testing.T) {
	a, err := parseSourceAddr("::1#53")
	if err != nil || a.IP.String() != "::1" || a.Port != 53 {
		t.Errorf("parseSourceAddr = %v, %v", a, err)
	}
	if _, err := parseSourceAddr("127.0.0.1#99999"); err == nil {
		t.Error("bad port accepted")
	}
}

func TestLookupOption(t *testing.T) {
	if o, err := lookupOption("tls"); err != nil || o.names[0] != "tls" {
		t.Errorf("exact match should win over prefix: %v %v", o, err)
	}
	if _, err := lookupOption(""); err == nil {
		t.Error("empty option accepted")
	}
}

func TestTransportString(t *testing.T) {
	for tr, want := range map[Transport]string{UDP: "UDP", TCP: "TCP", TLS: "TLS", HTTPS: "HTTPS"} {
		if tr.String() != want {
			t.Errorf("%d.String() = %s", tr, tr.String())
		}
	}
	o := DefaultOptions()
	for tr, want := range map[Transport]int{UDP: 53, TCP: 53, TLS: 853, HTTPS: 443} {
		o.Transport = tr
		if o.port() != want {
			t.Errorf("default port for %v = %d", tr, o.port())
		}
	}
	o.Port = 5353
	if o.port() != 5353 {
		t.Error("explicit port ignored")
	}
}
