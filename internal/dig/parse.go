package dig

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Parse parses a dig command line (without the program name).
func Parse(args []string) (*Config, error) {
	return parseArgs(args, DefaultOptions(), "", true)
}

type parser struct {
	cfg          *Config
	global       Options
	globalServer string
	queries      []*Query
	cur          *Query
	seenName     bool
	words        []string
}

func parseArgs(args []string, base Options, baseServer string, addDefault bool) (*Config, error) {
	p := &parser{cfg: &Config{}, global: base, globalServer: baseServer}
	p.cur = p.newQuery()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "" {
			continue
		}
		p.words = append(p.words, a)
		var err error
		switch {
		case strings.HasPrefix(a, "@"):
			err = p.setServer(a[1:])
		case strings.HasPrefix(a, "+"):
			err = p.queryOption(a)
		case strings.HasPrefix(a, "-") && len(a) > 1:
			var n int
			n, err = p.flag(args, i)
			for j := 1; j <= n; j++ {
				p.words = append(p.words, args[i+j])
			}
			i += n
		default:
			err = p.word(a)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := p.finish(addDefault); err != nil {
		return nil, err
	}
	p.cfg.global = p.global
	p.cfg.globalServer = p.globalServer
	return p.cfg, nil
}

func (p *parser) newQuery() *Query {
	return &Query{Type: dns.TypeA, Class: dns.ClassINET, Opts: p.global, Server: p.globalServer}
}

// apply changes options on the current query, and globally if no name has been seen yet.
func (p *parser) apply(f func(o *Options)) {
	if !p.seenName {
		f(&p.global)
	}
	f(&p.cur.Opts)
}

func (p *parser) setServer(s string) error {
	if s == "" {
		return fmt.Errorf("missing server after '@'")
	}
	if !p.seenName {
		p.globalServer = s
	}
	p.cur.Server = s
	return nil
}

func (p *parser) setName(name string) {
	if p.cur.Name != "" {
		p.queries = append(p.queries, p.cur)
		p.cur = p.newQuery()
	}
	p.cur.Name = name
	p.seenName = true
}

func (p *parser) word(a string) error {
	if !p.cur.TypeSet {
		if t, serial, ok := parseType(a); ok {
			p.cur.Type, p.cur.IXFRSerial, p.cur.TypeSet = t, serial, true
			return nil
		}
	}
	if !p.cur.ClassSet {
		if c, ok := parseClass(a); ok {
			p.cur.Class, p.cur.ClassSet = c, true
			return nil
		}
	}
	p.setName(a)
	return nil
}

func (p *parser) flag(args []string, i int) (int, error) {
	a := args[i]
	c := a[1]
	if strings.IndexByte("46hvrumi", c) >= 0 {
		if len(a) != 2 {
			return 0, fmt.Errorf("invalid option: %s", a)
		}
		switch c {
		case '4':
			p.apply(func(o *Options) { o.IPv4Only, o.IPv6Only = true, false })
		case '6':
			p.apply(func(o *Options) { o.IPv6Only, o.IPv4Only = true, false })
		case 'h':
			p.cfg.Help = true
		case 'v':
			p.cfg.Version = true
		case 'r':
			p.cfg.NoDigrc = true
		case 'u':
			p.apply(func(o *Options) { o.Microseconds = true })
		case 'm', 'i':
			// Accepted for compatibility; these have no effect.
		}
		return 0, nil
	}
	if strings.IndexByte("bcfkpqtxy", c) < 0 {
		return 0, fmt.Errorf("invalid option: %s", a)
	}
	val, consumed := a[2:], 0
	if val == "" {
		if i+1 >= len(args) {
			return 0, fmt.Errorf("option -%c requires an argument", c)
		}
		val, consumed = args[i+1], 1
	}
	switch c {
	case 'b':
		if _, err := parseSourceAddr(val); err != nil {
			return 0, err
		}
		p.apply(func(o *Options) { o.SourceAddr = val })
	case 'c':
		cl, ok := parseClass(val)
		if !ok {
			return 0, fmt.Errorf("invalid class: %s", val)
		}
		p.cur.Class, p.cur.ClassSet = cl, true
	case 'f':
		p.cfg.BatchFile = val
	case 'k':
		p.cfg.KeyFile = val
	case 'p':
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("invalid port number: %s", val)
		}
		p.apply(func(o *Options) { o.Port = n })
	case 'q':
		p.setName(val)
	case 't':
		t, serial, ok := parseType(val)
		if !ok {
			return 0, fmt.Errorf("invalid type: %s", val)
		}
		p.cur.Type, p.cur.IXFRSerial, p.cur.TypeSet = t, serial, true
	case 'x':
		rev, err := dns.ReverseAddr(val)
		if err != nil {
			return 0, fmt.Errorf("invalid IP address for -x: %s", val)
		}
		p.setName(rev)
		if !p.cur.TypeSet {
			p.cur.Type, p.cur.TypeSet = dns.TypePTR, true
		}
		p.cur.Class = dns.ClassINET
	case 'y':
		key, err := parseTSIG(val)
		if err != nil {
			return 0, err
		}
		p.cfg.TSIG = key
	}
	return consumed, nil
}

func (p *parser) finish(addDefault bool) error {
	if p.cur.Name != "" {
		p.queries = append(p.queries, p.cur)
	} else if len(p.queries) == 0 && addDefault && p.cfg.BatchFile == "" {
		// Like dig: no name means "query the root servers".
		p.cur.Name = "."
		if !p.cur.TypeSet {
			p.cur.Type = dns.TypeNS
		}
		p.queries = append(p.queries, p.cur)
	}
	for _, q := range p.queries {
		q.Name = dns.Fqdn(q.Name)
		if _, ok := dns.IsDomainName(q.Name); !ok {
			return fmt.Errorf("'%s' is not a legal name", q.Name)
		}
		q.Args = p.words
	}
	p.cfg.Queries = p.queries
	return nil
}

func parseType(s string) (uint16, uint32, bool) {
	u := strings.ToUpper(s)
	if strings.HasPrefix(u, "IXFR=") {
		n, err := strconv.ParseUint(u[5:], 10, 32)
		if err != nil {
			return 0, 0, false
		}
		return dns.TypeIXFR, uint32(n), true
	}
	if t, ok := dns.StringToType[u]; ok {
		return t, 0, true
	}
	if strings.HasPrefix(u, "TYPE") {
		if n, err := strconv.ParseUint(u[4:], 10, 16); err == nil {
			return uint16(n), 0, true
		}
	}
	return 0, 0, false
}

func parseClass(s string) (uint16, bool) {
	u := strings.ToUpper(s)
	if c, ok := dns.StringToClass[u]; ok {
		return c, true
	}
	if strings.HasPrefix(u, "CLASS") {
		if n, err := strconv.ParseUint(u[5:], 10, 16); err == nil {
			return uint16(n), true
		}
	}
	return 0, false
}

// parseSourceAddr parses -b's "address[#port]".
func parseSourceAddr(s string) (*net.UDPAddr, error) {
	host, port := s, 0
	if i := strings.LastIndexByte(s, '#'); i >= 0 {
		host = s[:i]
		n, err := strconv.Atoi(s[i+1:])
		if err != nil || n < 0 || n > 65535 {
			return nil, fmt.Errorf("invalid source port: %s", s)
		}
		port = n
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("invalid source address: %s", s)
	}
	return &net.UDPAddr{IP: ip, Port: port}, nil
}

var tsigAlgorithms = map[string]string{
	"hmac-sha1":   dns.HmacSHA1,
	"hmac-sha224": dns.HmacSHA224,
	"hmac-sha256": dns.HmacSHA256,
	"hmac-sha384": dns.HmacSHA384,
	"hmac-sha512": dns.HmacSHA512,
}

func newTSIGKey(alg, name, secret string) (*TSIGKey, error) {
	a, ok := tsigAlgorithms[strings.ToLower(strings.TrimSuffix(alg, "."))]
	if !ok {
		return nil, fmt.Errorf("unsupported TSIG algorithm: %s", alg)
	}
	if name == "" {
		return nil, fmt.Errorf("missing TSIG key name")
	}
	if _, err := base64.StdEncoding.DecodeString(secret); err != nil || secret == "" {
		return nil, fmt.Errorf("invalid TSIG secret for key %s", name)
	}
	return &TSIGKey{Name: dns.Fqdn(strings.ToLower(name)), Algorithm: a, Secret: secret}, nil
}

// parseTSIG parses -y's "[hmac:]name:secret".
func parseTSIG(s string) (*TSIGKey, error) {
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return newTSIGKey("hmac-sha256", parts[0], parts[1])
	case 3:
		return newTSIGKey(parts[0], parts[1], parts[2])
	}
	return nil, fmt.Errorf("invalid TSIG key, expected [hmac:]name:secret")
}

var (
	keyNameRe = regexp.MustCompile(`key\s+"?([^"\s{]+)"?\s*\{`)
	keyAlgRe  = regexp.MustCompile(`algorithm\s+"?([\w.-]+)"?\s*;`)
	keySecRe  = regexp.MustCompile(`secret\s+"([^"]+)"\s*;`)
)

// parseKeyFile parses a BIND-style key file as used with -k.
func parseKeyFile(data []byte) (*TSIGKey, error) {
	s := string(data)
	name, alg, sec := keyNameRe.FindStringSubmatch(s), keyAlgRe.FindStringSubmatch(s), keySecRe.FindStringSubmatch(s)
	if name == nil || alg == nil || sec == nil {
		return nil, fmt.Errorf("could not parse key file (expected key, algorithm and secret)")
	}
	return newTSIGKey(alg[1], name[1], sec[1])
}

// parseSubnet parses an EDNS client-subnet value "addr[/prefix]".
func parseSubnet(s string) (*dns.EDNS0_SUBNET, error) {
	addr, prefix, hasPrefix := strings.Cut(s, "/")
	if addr == "0" {
		addr, prefix, hasPrefix = "0.0.0.0", "0", true
	}
	ip := net.ParseIP(addr)
	if ip == nil {
		return nil, fmt.Errorf("invalid subnet address: %s", s)
	}
	e := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET}
	bits := 128
	if ip4 := ip.To4(); ip4 != nil {
		ip, bits = ip4, 32
		e.Family = 1
	} else {
		e.Family = 2
	}
	n := bits
	if hasPrefix {
		v, err := strconv.Atoi(prefix)
		if err != nil || v < 0 || v > bits {
			return nil, fmt.Errorf("invalid subnet prefix length: %s", s)
		}
		n = v
	}
	e.SourceNetmask = uint8(n)
	e.Address = ip.Mask(net.CIDRMask(n, bits))
	return e, nil
}

// ---- +query options ----

type optSetter func(p *parser, on bool, val string, hasVal bool) error

type queryOpt struct {
	names []string // canonical name first, then exact-match aliases
	set   optSetter
}

func boolOpt(f func(o *Options, on bool)) optSetter {
	return func(p *parser, on bool, val string, hasVal bool) error {
		if hasVal {
			return fmt.Errorf("option does not take a value")
		}
		p.apply(func(o *Options) { f(o, on) })
		return nil
	}
}

func intOpt(min, max int, f func(o *Options, n int)) optSetter {
	return func(p *parser, on bool, val string, hasVal bool) error {
		if !on || !hasVal {
			return fmt.Errorf("option requires a value")
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < min || n > max {
			return fmt.Errorf("value must be between %d and %d", min, max)
		}
		p.apply(func(o *Options) { f(o, n) })
		return nil
	}
}

func setDisplay(o *Options, on bool) {
	o.Cmd, o.Comments, o.Question, o.Answer, o.Authority, o.Additional, o.Stats = on, on, on, on, on, on, on
}

func useTLSTransport(o *Options) {
	if o.Transport != HTTPS {
		o.Transport = TLS
	}
}

func httpsOpt(get bool) optSetter {
	return func(p *parser, on bool, val string, hasVal bool) error {
		if on && hasVal && !strings.HasPrefix(val, "/") {
			return fmt.Errorf("HTTPS path must start with '/'")
		}
		p.apply(func(o *Options) {
			if !on {
				if o.Transport == HTTPS {
					o.Transport = UDP
				}
				return
			}
			o.Transport, o.HTTPSGet = HTTPS, get
			if hasVal {
				o.HTTPSPath = val
			}
		})
		return nil
	}
}

var queryOptions = []queryOpt{
	{[]string{"aaflag", "aa", "aaonly"}, boolOpt(func(o *Options, on bool) { o.AA = on })},
	{[]string{"adflag", "ad"}, boolOpt(func(o *Options, on bool) { o.AD = on })},
	{[]string{"additional"}, boolOpt(func(o *Options, on bool) { o.Additional = on })},
	{[]string{"all"}, boolOpt(setDisplay)},
	{[]string{"answer"}, boolOpt(func(o *Options, on bool) { o.Answer = on })},
	{[]string{"authority"}, boolOpt(func(o *Options, on bool) { o.Authority = on })},
	{[]string{"bufsize"}, intOpt(0, 65535, func(o *Options, n int) { o.BufSize = uint16(n); o.enableEDNS() })},
	{[]string{"cdflag", "cd"}, boolOpt(func(o *Options, on bool) { o.CD = on })},
	{[]string{"class"}, boolOpt(func(o *Options, on bool) { o.ClassID = on })},
	{[]string{"cmd"}, boolOpt(func(o *Options, on bool) { o.Cmd = on })},
	{[]string{"comments"}, boolOpt(func(o *Options, on bool) { o.Comments = on })},
	{[]string{"cookie"}, func(p *parser, on bool, val string, hasVal bool) error {
		if on && hasVal {
			if b, err := hex.DecodeString(val); err != nil || len(b) < 8 || len(b) > 40 {
				return fmt.Errorf("cookie must be 8 to 40 bytes of hex")
			}
		}
		p.apply(func(o *Options) {
			o.Cookie, o.CookieValue = on, ""
			if on {
				o.CookieValue = val
				o.enableEDNS()
			}
		})
		return nil
	}},
	{[]string{"dnssec", "do"}, boolOpt(func(o *Options, on bool) {
		o.DNSSEC = on
		if on {
			o.enableEDNS()
		}
	})},
	{[]string{"edns"}, func(p *parser, on bool, val string, hasVal bool) error {
		v := 0
		if on && hasVal {
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > 255 {
				return fmt.Errorf("EDNS version must be between 0 and 255")
			}
			v = n
		}
		p.apply(func(o *Options) {
			if on {
				o.EDNS = v
			} else {
				o.EDNS = -1
			}
		})
		return nil
	}},
	{[]string{"fail"}, boolOpt(func(o *Options, on bool) { o.FailOnServfail = on })},
	{[]string{"https"}, httpsOpt(false)},
	{[]string{"https-get"}, httpsOpt(true)},
	{[]string{"identify"}, boolOpt(func(o *Options, on bool) { o.Identify = on })},
	{[]string{"ignore"}, boolOpt(func(o *Options, on bool) { o.Ignore = on })},
	{[]string{"nsid"}, boolOpt(func(o *Options, on bool) {
		o.NSID = on
		if on {
			o.enableEDNS()
		}
	})},
	{[]string{"qr"}, boolOpt(func(o *Options, on bool) { o.QR = on })},
	{[]string{"question"}, boolOpt(func(o *Options, on bool) { o.Question = on })},
	{[]string{"recurse", "rec"}, boolOpt(func(o *Options, on bool) { o.Recurse = on })},
	{[]string{"retry"}, intOpt(0, 100, func(o *Options, n int) { o.Tries = n + 1 })},
	{[]string{"short"}, boolOpt(func(o *Options, on bool) { o.Short = on })},
	{[]string{"stats"}, boolOpt(func(o *Options, on bool) { o.Stats = on })},
	{[]string{"subnet"}, func(p *parser, on bool, val string, hasVal bool) error {
		if on {
			if !hasVal {
				return fmt.Errorf("option requires a value")
			}
			if _, err := parseSubnet(val); err != nil {
				return err
			}
		}
		p.apply(func(o *Options) {
			o.Subnet = ""
			if on {
				o.Subnet = val
				o.enableEDNS()
			}
		})
		return nil
	}},
	{[]string{"tcp", "vc"}, boolOpt(func(o *Options, on bool) {
		if on && o.Transport == UDP {
			o.Transport = TCP
		} else if !on && o.Transport == TCP {
			o.Transport = UDP
		}
	})},
	{[]string{"time"}, intOpt(1, 3600, func(o *Options, n int) { o.Timeout = time.Duration(n) * time.Second })},
	{[]string{"tls"}, boolOpt(func(o *Options, on bool) {
		if on {
			useTLSTransport(o)
		} else if o.Transport == TLS {
			o.Transport = UDP
		}
	})},
	{[]string{"tls-ca"}, func(p *parser, on bool, val string, hasVal bool) error {
		p.apply(func(o *Options) {
			o.TLSVerify, o.TLSCAFile = on, ""
			if on {
				o.TLSCAFile = val
				useTLSTransport(o)
			}
		})
		return nil
	}},
	{[]string{"tls-hostname"}, func(p *parser, on bool, val string, hasVal bool) error {
		if on && (!hasVal || val == "") {
			return fmt.Errorf("option requires a value")
		}
		p.apply(func(o *Options) {
			o.TLSHostname = ""
			if on {
				o.TLSHostname, o.TLSVerify = val, true
				useTLSTransport(o)
			}
		})
		return nil
	}},
	{[]string{"trace"}, boolOpt(func(o *Options, on bool) { o.Trace = on })},
	{[]string{"tries"}, intOpt(1, 100, func(o *Options, n int) { o.Tries = n })},
	{[]string{"ttlid"}, boolOpt(func(o *Options, on bool) { o.TTLID = on })},
	{[]string{"ttlunits"}, boolOpt(func(o *Options, on bool) { o.TTLUnits = on })},
}

func lookupOption(name string) (*queryOpt, error) {
	for i := range queryOptions {
		for _, n := range queryOptions[i].names {
			if n == name {
				return &queryOptions[i], nil
			}
		}
	}
	var match *queryOpt
	for i := range queryOptions {
		if name != "" && strings.HasPrefix(queryOptions[i].names[0], name) {
			if match != nil {
				return nil, fmt.Errorf("ambiguous")
			}
			match = &queryOptions[i]
		}
	}
	if match == nil {
		return nil, fmt.Errorf("unknown")
	}
	return match, nil
}

func (p *parser) queryOption(a string) error {
	name, val, hasVal := strings.Cut(a[1:], "=")
	name = strings.ToLower(name)
	on := true
	if strings.HasPrefix(name, "no") {
		on, name = false, name[2:]
	}
	opt, err := lookupOption(name)
	if err != nil {
		return fmt.Errorf("invalid query option: %s (%v)", a, err)
	}
	if err := opt.set(p, on, val, hasVal); err != nil {
		return fmt.Errorf("invalid query option: %s (%v)", a, err)
	}
	return nil
}
