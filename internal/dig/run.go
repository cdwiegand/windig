package dig

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/cdwiegand/windig/internal/sysdns"
)

// Exit codes, matching dig.
const (
	ExitOK       = 0
	ExitUsage    = 1
	ExitBatch    = 8
	ExitNoReply  = 9
	ExitInternal = 10
)

// Env holds everything Main needs from the outside world, so it can be tested.
type Env struct {
	Stdout        io.Writer
	Stderr        io.Writer
	Now           func() time.Time
	SystemServers func() ([]string, error)
	LookupHost    func(ctx context.Context, host string) ([]string, error)
	ReadFile      func(name string) ([]byte, error)
	HomeDir       func() (string, error)
	NewID         func() uint16
	// TLSConfig, if set, is the base TLS configuration (e.g. custom roots).
	TLSConfig *tls.Config
	// RootHints are NS and address records used by +trace when the resolver
	// won't answer ". NS". Nil means the built-in IANA root servers.
	RootHints []dns.RR
	Version   string
}

// DefaultEnv returns an Env wired to the real system.
func DefaultEnv(version string) Env {
	return Env{Version: version}
}

func (e *Env) fill() {
	if e.Stdout == nil {
		e.Stdout = os.Stdout
	}
	if e.Stderr == nil {
		e.Stderr = os.Stderr
	}
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.SystemServers == nil {
		e.SystemServers = sysdns.Servers
	}
	if e.LookupHost == nil {
		e.LookupHost = net.DefaultResolver.LookupHost
	}
	if e.ReadFile == nil {
		e.ReadFile = os.ReadFile
	}
	if e.HomeDir == nil {
		e.HomeDir = os.UserHomeDir
	}
	if e.NewID == nil {
		e.NewID = dns.Id
	}
	if e.RootHints == nil {
		e.RootHints = builtinRootHints()
	}
	if e.Version == "" {
		e.Version = "dev"
	}
}

type runner struct {
	env           Env
	cfg           *Config
	printedGlobal bool
}

type server struct {
	ip   string // address to connect to (may include an IPv6 zone)
	name string // how to display it (hostname as given, or the IP)
}

func (s server) addr(port int) string {
	return net.JoinHostPort(s.ip, strconv.Itoa(port))
}

func (s server) isIPv4() bool {
	host, _, _ := strings.Cut(s.ip, "%")
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

func readDigrc(env *Env) []string {
	home, err := env.HomeDir()
	if err != nil || home == "" {
		return nil
	}
	data, err := env.ReadFile(filepath.Join(home, ".digrc"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		out = append(out, strings.Fields(line)...)
	}
	return out
}

// Main runs dig with the given arguments and returns the process exit code.
func Main(args []string, env Env) int {
	env.fill()
	full := args
	noRC := false
	for _, a := range args {
		if a == "-r" {
			noRC = true
		}
	}
	if !noRC {
		if rc := readDigrc(&env); len(rc) > 0 {
			full = append(rc, args...)
		}
	}
	cfg, err := Parse(full)
	if err != nil {
		fmt.Fprintf(env.Stderr, "dig: %v\nTry 'dig -h' for help.\n", err)
		return ExitUsage
	}
	if cfg.Help {
		_, _ = io.WriteString(env.Stdout, usageText)
		return ExitOK
	}
	if cfg.Version {
		fmt.Fprintf(env.Stderr, "windig %s (DiG-compatible DNS lookup utility for Windows)\n", env.Version)
		return ExitOK
	}
	if cfg.KeyFile != "" {
		data, err := env.ReadFile(cfg.KeyFile)
		if err == nil {
			cfg.TSIG, err = parseKeyFile(data)
		}
		if err != nil {
			fmt.Fprintf(env.Stderr, "dig: couldn't read key file '%s': %v\n", cfg.KeyFile, err)
			return ExitInternal
		}
	}
	r := &runner{env: env, cfg: cfg}
	ctx := context.Background()
	code := ExitOK
	record := func(c int) {
		if c != ExitOK && code == ExitOK {
			code = c
		}
	}
	for _, q := range cfg.Queries {
		record(r.run(ctx, q))
	}
	if cfg.BatchFile != "" {
		record(r.runBatch(ctx))
	}
	return code
}

func (r *runner) runBatch(ctx context.Context) int {
	data, err := r.env.ReadFile(r.cfg.BatchFile)
	if err != nil {
		fmt.Fprintf(r.env.Stderr, "dig: couldn't open batch file '%s': %v\n", r.cfg.BatchFile, err)
		return ExitBatch
	}
	code := ExitOK
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		lc, err := parseArgs(strings.Fields(line), r.cfg.global, r.cfg.globalServer, false)
		if err != nil {
			fmt.Fprintf(r.env.Stderr, "dig: %v\n", err)
			if code == ExitOK {
				code = ExitUsage
			}
			continue
		}
		for _, q := range lc.Queries {
			if c := r.run(ctx, q); c != ExitOK && code == ExitOK {
				code = c
			}
		}
	}
	return code
}

func (r *runner) resolveServers(ctx context.Context, q *Query) ([]server, int) {
	o := &q.Opts
	var list []server
	if q.Server != "" {
		host, _, _ := strings.Cut(q.Server, "%")
		if net.ParseIP(host) != nil {
			list = append(list, server{ip: q.Server, name: q.Server})
		} else {
			addrs, err := r.env.LookupHost(ctx, q.Server)
			if err != nil || len(addrs) == 0 {
				fmt.Fprintf(r.env.Stderr, "dig: couldn't get address for '%s': not found\n", q.Server)
				return nil, ExitInternal
			}
			for _, a := range addrs {
				list = append(list, server{ip: a, name: q.Server})
			}
		}
	} else {
		addrs, err := r.env.SystemServers()
		if err != nil || len(addrs) == 0 {
			addrs = []string{"127.0.0.1", "::1"}
		}
		for _, a := range addrs {
			list = append(list, server{ip: a, name: a})
		}
	}
	var out []server
	for _, s := range list {
		if (o.IPv4Only && !s.isIPv4()) || (o.IPv6Only && s.isIPv4()) {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		fmt.Fprintln(r.env.Stderr, "dig: no usable name servers for the selected address family")
		return nil, ExitInternal
	}
	return out, ExitOK
}

func (r *runner) banner(q *Query, nservers int) {
	o := &q.Opts
	if o.Short || !o.Cmd {
		return
	}
	w := r.env.Stdout
	fmt.Fprintf(w, "\n; <<>> windig %s <<>> %s\n", r.env.Version, strings.Join(q.Args, " "))
	if q.Server != "" {
		plural := "s"
		if nservers == 1 {
			plural = ""
		}
		fmt.Fprintf(w, "; (%d server%s found)\n", nservers, plural)
	}
	if !r.printedGlobal {
		fmt.Fprintln(w, ";; global options: +cmd")
		r.printedGlobal = true
	}
}

func randomCookie() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *runner) buildMessage(q *Query) *dns.Msg {
	o := &q.Opts
	m := &dns.Msg{}
	m.Id = r.env.NewID()
	m.Opcode = dns.OpcodeQuery
	m.RecursionDesired = o.Recurse
	m.AuthenticatedData = o.AD
	m.CheckingDisabled = o.CD
	m.Authoritative = o.AA
	m.Question = []dns.Question{{Name: q.Name, Qtype: q.Type, Qclass: q.Class}}
	if o.EDNS >= 0 {
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(o.BufSize)
		opt.SetVersion(uint8(o.EDNS))
		if o.DNSSEC {
			opt.SetDo()
		}
		if o.NSID {
			opt.Option = append(opt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
		}
		if o.Cookie {
			c := o.CookieValue
			if c == "" {
				c = randomCookie()
			}
			opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: c})
		}
		if o.Subnet != "" {
			if e, err := parseSubnet(o.Subnet); err == nil {
				opt.Option = append(opt.Option, e)
			}
		}
		m.Extra = append(m.Extra, opt)
	}
	if key := r.cfg.TSIG; key != nil {
		m.SetTsig(key.Name, key.Algorithm, 300, r.env.Now().Unix())
	}
	return m
}

func (r *runner) run(ctx context.Context, q *Query) int {
	o := &q.Opts
	servers, code := r.resolveServers(ctx, q)
	if code != ExitOK {
		return code
	}
	if o.Trace {
		return r.trace(ctx, q, servers)
	}
	if q.Type == dns.TypeAXFR || q.Type == dns.TypeIXFR {
		return r.transfer(ctx, q, servers)
	}
	r.banner(q, len(servers))
	m := r.buildMessage(q)
	p := &printer{w: r.env.Stdout, o: o}
	if o.QR && !o.Short {
		p.message(m, true)
		size := 0
		if b, err := m.Pack(); err == nil {
			size = len(b)
		}
		fmt.Fprintf(r.env.Stdout, ";; QUERY SIZE: %d\n\n", size)
	}
	for i, s := range servers {
		resp, rtt, proto, err := r.exchangeWithRetry(ctx, q, m, s)
		if err != nil {
			continue
		}
		if resp.Rcode == dns.RcodeServerFailure && !o.FailOnServfail && i < len(servers)-1 {
			fmt.Fprintf(r.env.Stdout, ";; Got SERVFAIL reply from %s, trying next server\n", s.ip)
			continue
		}
		if r.cfg.TSIG != nil && resp.IsTsig() == nil {
			fmt.Fprintln(r.env.Stdout, ";; WARNING: response was not signed; expected a TSIG")
		}
		if o.Short {
			p.short(resp, s, rtt)
			return ExitOK
		}
		p.message(resp, false)
		if o.Stats {
			p.stats(rtt, s, o.port(), proto, r.env.Now(), msgSize(resp))
		}
		return ExitOK
	}
	fmt.Fprintln(r.env.Stdout, ";; no servers could be reached")
	return ExitNoReply
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}

func describeErr(err error) string {
	if isTimeout(err) {
		return "timed out"
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "refused") || strings.Contains(s, "forcibly closed") || strings.Contains(s, "connection reset") {
		return "connection refused"
	}
	return err.Error()
}

func (r *runner) exchangeWithRetry(ctx context.Context, q *Query, m *dns.Msg, s server) (*dns.Msg, time.Duration, Transport, error) {
	o := &q.Opts
	var lastErr error
	tries := o.Tries
	if tries < 1 {
		tries = 1
	}
	for i := 0; i < tries; i++ {
		resp, rtt, proto, err := r.exchange(ctx, q, m, s)
		if err == nil {
			return resp, rtt, proto, nil
		}
		lastErr = err
		fmt.Fprintf(r.env.Stdout, ";; communications error to %s#%d: %s\n", s.ip, o.port(), describeErr(err))
	}
	return nil, 0, o.Transport, lastErr
}

func (r *runner) tlsConfig(o *Options, s server) (*tls.Config, error) {
	var cfg *tls.Config
	if r.env.TLSConfig != nil {
		cfg = r.env.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	cfg.MinVersion = tls.VersionTLS12
	serverName := o.TLSHostname
	if serverName == "" {
		serverName = s.name
		if host, _, _ := strings.Cut(serverName, "%"); net.ParseIP(host) != nil {
			serverName = host
		}
	}
	cfg.ServerName = serverName
	if !o.TLSVerify {
		// Like dig, +tls/+https without +tls-ca or +tls-hostname is opportunistic.
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}
	if o.TLSCAFile != "" {
		pem, err := r.env.ReadFile(o.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates found in %s", o.TLSCAFile)
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func (r *runner) client(q *Query, t Transport, s server) (*dns.Client, error) {
	o := &q.Opts
	c := &dns.Client{Timeout: o.Timeout}
	switch t {
	case TCP:
		c.Net = "tcp"
	case TLS:
		c.Net = "tcp-tls"
		cfg, err := r.tlsConfig(o, s)
		if err != nil {
			return nil, err
		}
		c.TLSConfig = cfg
	default:
		c.Net = "udp"
	}
	if o.SourceAddr != "" {
		src, err := parseSourceAddr(o.SourceAddr)
		if err != nil {
			return nil, err
		}
		d := &net.Dialer{Timeout: o.Timeout}
		if t == UDP {
			d.LocalAddr = src
		} else {
			d.LocalAddr = &net.TCPAddr{IP: src.IP, Port: src.Port}
		}
		c.Dialer = d
	}
	if key := r.cfg.TSIG; key != nil {
		c.TsigSecret = map[string]string{key.Name: key.Secret}
	}
	return c, nil
}

func (r *runner) exchange(ctx context.Context, q *Query, m *dns.Msg, s server) (*dns.Msg, time.Duration, Transport, error) {
	o := &q.Opts
	if o.Transport == HTTPS {
		return r.exchangeHTTPS(ctx, q, m, s)
	}
	c, err := r.client(q, o.Transport, s)
	if err != nil {
		return nil, 0, o.Transport, err
	}
	resp, rtt, err := c.ExchangeContext(ctx, m, s.addr(o.port()))
	if err != nil {
		return nil, 0, o.Transport, err
	}
	if o.Transport == UDP && resp.Truncated && !o.Ignore {
		fmt.Fprintln(r.env.Stdout, ";; Truncated, retrying in TCP mode.")
		if c, err = r.client(q, TCP, s); err != nil {
			return nil, 0, TCP, err
		}
		resp, rtt, err = c.ExchangeContext(ctx, m, s.addr(o.port()))
		return resp, rtt, TCP, err
	}
	return resp, rtt, o.Transport, nil
}

func (r *runner) exchangeHTTPS(ctx context.Context, q *Query, m *dns.Msg, s server) (*dns.Msg, time.Duration, Transport, error) {
	o := &q.Opts
	cfg, err := r.tlsConfig(o, s)
	if err != nil {
		return nil, 0, HTTPS, err
	}
	dialer := &net.Dialer{Timeout: o.Timeout}
	if o.SourceAddr != "" {
		if src, err := parseSourceAddr(o.SourceAddr); err == nil {
			dialer.LocalAddr = &net.TCPAddr{IP: src.IP, Port: src.Port}
		}
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DialContext: dialer.DialContext}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: o.Timeout}

	wire := m.Copy()
	wire.Id = 0 // RFC 8484 recommends ID 0 for cacheability
	packed, err := wire.Pack()
	if err != nil {
		return nil, 0, HTTPS, err
	}
	url := "https://" + s.addr(o.port()) + o.HTTPSPath
	var req *http.Request
	if o.HTTPSGet {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, url+"?dns="+base64.RawURLEncoding.EncodeToString(packed), nil)
	} else {
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(packed))
		if req != nil {
			req.Header.Set("Content-Type", "application/dns-message")
		}
	}
	if err != nil {
		return nil, 0, HTTPS, err
	}
	req.Header.Set("Accept", "application/dns-message")
	if cfg.ServerName != "" {
		req.Host = net.JoinHostPort(cfg.ServerName, strconv.Itoa(o.port()))
		if o.port() == 443 {
			req.Host = cfg.ServerName
		}
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, HTTPS, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	rtt := time.Since(start)
	if err != nil {
		return nil, 0, HTTPS, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, HTTPS, fmt.Errorf("HTTP error %s", resp.Status)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(body); err != nil {
		return nil, 0, HTTPS, fmt.Errorf("bad DNS response: %w", err)
	}
	return msg, rtt, HTTPS, nil
}
