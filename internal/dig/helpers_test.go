package dig

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	mathrand "math/rand"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var fixedNow = time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)

// startOn starts UDP and TCP DNS servers on ip:port (port 0 picks one) and returns the port.
func startOn(t *testing.T, ip string, port int, h dns.Handler, tsig map[string]string) (int, error) {
	t.Helper()
	if port == 0 {
		// Windows (Hyper-V/WSL) reserves large blocks of the ephemeral range per
		// protocol, so an OS-assigned port is often unusable for the other protocol.
		// Random ports below the ephemeral range avoid those reservations.
		port = 20000 + mathrand.Intn(20000)
	}
	l, err := net.Listen("tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	pc, err := net.ListenPacket("udp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		l.Close()
		return 0, err
	}
	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: h, TsigSecret: tsig},
		{Listener: l, Handler: h, TsigSecret: tsig},
	} {
		srv := srv
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	warmUpUDP(net.JoinHostPort(ip, strconv.Itoa(port)))
	return port, nil
}

// warmUpUDP pokes a freshly bound UDP socket until it answers. Some Windows
// machines (security filters) silently drop the first datagram to a new socket.
func warmUpUDP(addr string) {
	m := new(dns.Msg)
	m.SetQuestion("warmup.invalid.", dns.TypeA)
	m.RecursionDesired = false
	c := &dns.Client{Timeout: 200 * time.Millisecond}
	for i := 0; i < 10; i++ {
		if _, _, err := c.Exchange(m, addr); err == nil {
			return
		}
	}
}

// startServer starts a DNS server on 127.0.0.1 and returns its port.
func startServer(t *testing.T, h dns.Handler) int {
	t.Helper()
	return startServerTSIG(t, h, nil)
}

func startServerTSIG(t *testing.T, h dns.Handler, tsig map[string]string) int {
	t.Helper()
	var lastErr error
	for i := 0; i < 50; i++ {
		port, err := startOn(t, "127.0.0.1", 0, h, tsig)
		if err == nil {
			return port
		}
		lastErr = err
	}
	t.Fatalf("could not start test DNS server: %v", lastErr)
	return 0
}

// startServersSamePort starts one server per loopback IP, all on the same port.
func startServersSamePort(t *testing.T, handlers map[string]dns.Handler) int {
	t.Helper()
	ips := make([]string, 0, len(handlers))
	for ip := range handlers {
		ips = append(ips, ip)
	}
outer:
	for attempt := 0; attempt < 50; attempt++ {
		port, err := startOn(t, ips[0], 0, handlers[ips[0]], nil)
		if err != nil {
			continue
		}
		for _, ip := range ips[1:] {
			if _, err := startOn(t, ip, port, handlers[ip], nil); err != nil {
				continue outer
			}
		}
		return port
	}
	t.Fatal("could not start test DNS servers on a shared port")
	return 0
}

func mustRR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

// exampleZone answers queries for a small example.test zone.
func exampleZone(req *dns.Msg, udp bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = true
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	soa := mustRR("example.test. 3600 IN SOA ns.example.test. admin.example.test. 2026112701 7200 3600 1209600 300")
	switch {
	case name == "www.example.test." && q.Qtype == dns.TypeA:
		m.Answer = append(m.Answer, mustRR("www.example.test. 300 IN A 192.0.2.1"))
	case name == "www.example.test." && q.Qtype == dns.TypeAAAA:
		m.Answer = append(m.Answer, mustRR("www.example.test. 300 IN AAAA 2001:db8::1"))
	case name == "example.test." && q.Qtype == dns.TypeMX:
		m.Answer = append(m.Answer, mustRR("example.test. 3600 IN MX 10 mail.example.test."))
		m.Extra = append(m.Extra, mustRR("mail.example.test. 3600 IN A 192.0.2.25"))
	case name == "example.test." && q.Qtype == dns.TypeNS:
		m.Answer = append(m.Answer, mustRR("example.test. 3600 IN NS ns.example.test."))
		m.Ns = append(m.Ns, mustRR("example.test. 3600 IN NS ns.example.test."))
	case name == "alias.example.test.":
		m.Answer = append(m.Answer,
			mustRR("alias.example.test. 300 IN CNAME www.example.test."),
			mustRR("www.example.test. 300 IN A 192.0.2.1"))
	case name == "big.example.test." && q.Qtype == dns.TypeTXT:
		for i := 0; i < 20; i++ {
			m.Answer = append(m.Answer, mustRR(fmt.Sprintf(`big.example.test. 60 IN TXT "record %02d %s"`, i, strings.Repeat("x", 40))))
		}
	case name == "fail.example.test.":
		m.Rcode = dns.RcodeServerFailure
	case name == "1.2.0.192.in-addr.arpa." && q.Qtype == dns.TypePTR:
		m.Answer = append(m.Answer, mustRR("1.2.0.192.in-addr.arpa. 300 IN PTR www.example.test."))
	case name == "version.bind." && q.Qclass == dns.ClassCHAOS:
		m.Answer = append(m.Answer, mustRR(`version.bind. 0 CH TXT "test-server"`))
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, soa)
	}
	if opt := req.IsEdns0(); opt != nil {
		ropt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		ropt.SetUDPSize(1232)
		if opt.Do() {
			ropt.SetDo()
		}
		for _, o := range opt.Option {
			switch o := o.(type) {
			case *dns.EDNS0_NSID:
				ropt.Option = append(ropt.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID, Nsid: fmt.Sprintf("%x", "test-ns")})
			case *dns.EDNS0_COOKIE:
				ropt.Option = append(ropt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: o.Cookie + "0102030405060708"})
			case *dns.EDNS0_SUBNET:
				e := *o
				e.SourceScope = o.SourceNetmask
				ropt.Option = append(ropt.Option, &e)
			}
		}
		if name == "fail.example.test." {
			ropt.Option = append(ropt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeProhibited, ExtraText: "go away"})
		}
		m.Extra = append(m.Extra, ropt)
	}
	if udp {
		size := 512
		if opt := req.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		m.Truncate(size)
	}
	return m
}

func isUDP(w dns.ResponseWriter) bool {
	_, ok := w.RemoteAddr().(*net.UDPAddr)
	return ok
}

var zoneRecords = []string{
	"example.test. 3600 IN SOA ns.example.test. admin.example.test. 2026112701 7200 3600 1209600 300",
	"example.test. 3600 IN NS ns.example.test.",
	"www.example.test. 300 IN A 192.0.2.1",
	"example.test. 3600 IN SOA ns.example.test. admin.example.test. 2026112701 7200 3600 1209600 300",
}

func exampleHandler() dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		q := req.Question[0]
		if q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR {
			if q.Name == "refused.test." {
				m := new(dns.Msg)
				m.SetRcode(req, dns.RcodeRefused)
				_ = w.WriteMsg(m)
				return
			}
			var rrs []dns.RR
			for _, s := range zoneRecords {
				rrs = append(rrs, mustRR(s))
			}
			ch := make(chan *dns.Envelope)
			tr := new(dns.Transfer)
			go func() {
				ch <- &dns.Envelope{RR: rrs[:2]}
				ch <- &dns.Envelope{RR: rrs[2:]}
				close(ch)
			}()
			_ = tr.Out(w, req, ch)
			return
		}
		m := exampleZone(req, isUDP(w))
		if req.IsTsig() != nil && w.TsigStatus() == nil {
			m.SetTsig(req.Extra[len(req.Extra)-1].Header().Name, dns.HmacSHA256, 300, time.Now().Unix())
		}
		_ = w.WriteMsg(m)
	}
}

type testOut struct {
	stdout, stderr bytes.Buffer
}

var retriedTimeout = regexp.MustCompile(`(?m)^;; communications error to [^\n]*: timed out\n`)

// answer returns stdout without retried-timeout lines. Some Windows machines
// (security filters) drop the first UDP datagram of a new flow; dig's normal
// retry recovers, but it logs the timeout. TestMainTimeout covers those lines.
func (o *testOut) answer() string {
	return retriedTimeout.ReplaceAllString(o.stdout.String(), "")
}

// testEnv returns an Env that never touches the real system's resolver config.
func testEnv(out *testOut) Env {
	var mu sync.Mutex
	var id uint16 = 4242
	return Env{
		Stdout:        &out.stdout,
		Stderr:        &out.stderr,
		Now:           func() time.Time { return fixedNow },
		SystemServers: func() ([]string, error) { return []string{"127.0.0.1"}, nil },
		LookupHost: func(_ context.Context, host string) ([]string, error) {
			if host == "ns.test" {
				return []string{"127.0.0.1"}, nil
			}
			return nil, fmt.Errorf("no such host")
		},
		HomeDir: func() (string, error) { return "", fmt.Errorf("no home") },
		NewID: func() uint16 {
			mu.Lock()
			defer mu.Unlock()
			return id
		},
		RootHints: []dns.RR{}, // never fall back to the real root servers in tests
		Version:   "1.2.3-test",
	}
}

func runDig(t *testing.T, env Env, out *testOut, args ...string) int {
	t.Helper()
	code := Main(args, env)
	if testing.Verbose() {
		t.Logf("dig %s => %d\nSTDOUT:\n%s\nSTDERR:\n%s", strings.Join(args, " "), code, out.stdout.String(), out.stderr.String())
	}
	return code
}

func port(p int) string { return "-p" + strconv.Itoa(p) }

// selfSignedCert creates a certificate valid for 127.0.0.1 and dns.test.
func selfSignedCert(t *testing.T) (tls.Certificate, []byte, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dns.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"dns.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, certPEM, pool
}
