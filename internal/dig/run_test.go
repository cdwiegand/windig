package dig

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mustContain(t *testing.T, out string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("output missing %q\n--- output ---\n%s", w, out)
		}
	}
}

func TestMainBasicQuery(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "www.example.test")
	if code != ExitOK {
		t.Fatalf("exit %d, stderr: %s", code, out.stderr.String())
	}
	mustContain(t, out.stdout.String(),
		"\n; <<>> windig 1.2.3-test <<>> @127.0.0.1 "+port(p)+" www.example.test\n",
		"; (1 server found)\n",
		";; global options: +cmd\n",
		";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n",
		";; flags: qr aa rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1\n",
		"; EDNS: version: 0, flags:; udp: 1232\n",
		";www.example.test.\t\tIN\tA\n",
		"www.example.test.\t300\tIN\tA\t192.0.2.1\n",
		";; SERVER: 127.0.0.1#"+strconv.Itoa(p)+"(127.0.0.1) (UDP)\n",
		";; WHEN: Fri Nov 27 10:00:00 UTC 2026\n",
		";; MSG SIZE  rcvd: ",
	)
}

func TestMainShortAndMultipleQueries(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	code := runDig(t, testEnv(&out), &out, "+short", "@127.0.0.1", port(p),
		"alias.example.test", "example.test", "MX", "-x", "192.0.2.1", "version.bind", "txt", "ch")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	want := "www.example.test.\n192.0.2.1\n10 mail.example.test.\nwww.example.test.\n\"test-server\"\n"
	if out.stdout.String() != want {
		t.Errorf("short output\n got %q\nwant %q", out.stdout.String(), want)
	}
}

func TestMainNoAllAnswer(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+noall", "+answer", "example.test", "mx")
	if got := out.stdout.String(); got != "example.test.\t\t3600\tIN\tMX\t10 mail.example.test.\n" {
		t.Errorf("got %q", got)
	}
}

func TestMainNXDomainAndEDNSOptions(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+nsid", "+cookie=0011223344556677",
		"+subnet=198.51.100.7/24", "+dnssec", "+qr", "-u", "missing.example.test")
	if code != ExitOK {
		t.Fatalf("NXDOMAIN should still exit 0, got %d", code)
	}
	mustContain(t, out.stdout.String(),
		";; Sending:\n",
		";; QUERY SIZE: ",
		"status: NXDOMAIN",
		"flags: do; udp: 1232",
		`; NSID: 74 65 73 74 2d 6e 73 ("test-ns")`,
		"; COOKIE: 00112233445566770102030405060708",
		"; CLIENT-SUBNET: 198.51.100.0/24/24",
		";; AUTHORITY SECTION:\nexample.test.",
		" usec\n",
	)
}

func TestMainEDE(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "fail.example.test")
	mustContain(t, out.stdout.String(), "status: SERVFAIL", "; EDE: 18 (Prohibited): (go away)")
}

func TestMainTruncationFallsBackToTCP(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+noedns", "big.example.test", "TXT")
	mustContain(t, out.stdout.String(), ";; Truncated, retrying in TCP mode.\n", "ANSWER: 20,", "(TCP)\n")

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+noedns", "+ignore", "big.example.test", "TXT")
	s := out.stdout.String()
	if strings.Contains(s, "Truncated") || !strings.Contains(s, "flags: qr aa tc rd ra") {
		t.Errorf("+ignore should keep truncated UDP answer:\n%s", s)
	}
}

func TestMainTCP(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+tcp", "-b", "127.0.0.1", "www.example.test")
	mustContain(t, out.stdout.String(), "192.0.2.1", "(TCP)\n")
}

func TestMainSourceAddressUDP(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "-b", "127.0.0.1", "+short", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("got %q", out.stdout.String())
	}
}

func TestMainSystemServersAndHostnameServer(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, port(p), "www.example.test")
	mustContain(t, out.stdout.String(), ";; SERVER: 127.0.0.1#"+strconv.Itoa(p)+"(127.0.0.1) (UDP)")
	if strings.Contains(out.stdout.String(), "server found") {
		t.Error("server count shown without @server")
	}

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@ns.test", port(p), "www.example.test")
	mustContain(t, out.stdout.String(), "; (1 server found)", "(ns.test) (UDP)")

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@unknown.test", "www.example.test"); code != ExitInternal {
		t.Errorf("unresolvable server exit = %d", code)
	}
	mustContain(t, out.stderr.String(), "couldn't get address for 'unknown.test'")

	// When the OS reports no servers dig falls back to localhost.
	out = testOut{}
	env := testEnv(&out)
	env.SystemServers = func() ([]string, error) { return nil, errors.New("boom") }
	runDig(t, env, &out, "-4", port(p), "+short", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("fallback to 127.0.0.1 failed: %q", out.stdout.String())
	}

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "-6", "www.example.test"); code != ExitInternal {
		t.Errorf("-6 with only IPv4 servers exit = %d", code)
	}
}

func TestMainServfailTriesNextServer(t *testing.T) {
	servfail := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	p := startServersSamePort(t, map[string]dns.Handler{"127.0.0.1": servfail, "127.0.0.2": exampleHandler()})
	env := func(out *testOut) Env {
		e := testEnv(out)
		e.SystemServers = func() ([]string, error) { return []string{"127.0.0.1", "127.0.0.2"}, nil }
		return e
	}
	var out testOut
	runDig(t, env(&out), &out, port(p), "+nofail", "www.example.test")
	mustContain(t, out.stdout.String(), ";; Got SERVFAIL reply from 127.0.0.1, trying next server", "192.0.2.1", "SERVER: 127.0.0.2#")

	out = testOut{}
	runDig(t, env(&out), &out, port(p), "www.example.test")
	mustContain(t, out.stdout.String(), "status: SERVFAIL", "SERVER: 127.0.0.1#")
}

func TestMainTimeout(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := pc.LocalAddr().(*net.UDPAddr).Port
	var out testOut
	start := time.Now()
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+time=1", "+tries=2", "www.example.test")
	if code != ExitNoReply {
		t.Errorf("exit = %d, want %d", code, ExitNoReply)
	}
	if c := strings.Count(out.stdout.String(), ";; communications error to 127.0.0.1#"+strconv.Itoa(p)+": timed out"); c != 2 {
		t.Errorf("got %d timeout lines:\n%s", c, out.stdout.String())
	}
	mustContain(t, out.stdout.String(), ";; no servers could be reached")
	if time.Since(start) > 10*time.Second {
		t.Error("timeout took too long")
	}
}

func TestMainTSIG(t *testing.T) {
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	p := startServerTSIG(t, exampleHandler(), map[string]string{"tsig-key.": secret})
	var out testOut
	env := testEnv(&out)
	env.Now = time.Now // TSIG signatures must carry the real time
	code := runDig(t, env, &out, "@127.0.0.1", port(p), "-y", "hmac-sha256:tsig-key:"+secret, "www.example.test")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	mustContain(t, out.stdout.String(), "192.0.2.1", ";; TSIG PSEUDOSECTION:\ntsig-key.\t\t0\tANY\tTSIG\thmac-sha256. ")
	if strings.Contains(out.stdout.String(), "WARNING") {
		t.Errorf("signed reply flagged as unsigned:\n%s", out.stdout.String())
	}

	// A server that doesn't know the key answers unsigned; dig must say so.
	plain := startServer(t, exampleHandler())
	out = testOut{}
	env = testEnv(&out)
	env.Now = time.Now
	runDig(t, env, &out, "@127.0.0.1", port(plain), "-y", "tsig-key:"+secret, "www.example.test")
	mustContain(t, out.stdout.String(), ";; WARNING: response was not signed; expected a TSIG")

	// The same key via a key file with -k.
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.conf")
	if err := os.WriteFile(keyFile, []byte(fmt.Sprintf("key \"tsig-key\" {\n algorithm hmac-sha256;\n secret \"%s\";\n};\n", secret)), 0o600); err != nil {
		t.Fatal(err)
	}
	out = testOut{}
	env = testEnv(&out)
	env.Now = time.Now
	env.ReadFile = os.ReadFile
	runDig(t, env, &out, "@127.0.0.1", port(p), "-k", keyFile, "+short", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("-k query output %q", out.stdout.String())
	}

	out = testOut{}
	env.ReadFile = os.ReadFile
	if code := runDig(t, env, &out, "-k", filepath.Join(dir, "missing.conf"), "x.test"); code != ExitInternal {
		t.Errorf("missing key file exit = %d", code)
	}
}

func TestMainAXFR(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "example.test", "AXFR")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	mustContain(t, out.stdout.String(),
		"example.test.\t\t3600\tIN\tSOA\tns.example.test.",
		"www.example.test.\t300\tIN\tA\t192.0.2.1\n",
		";; XFR size: 4 records (messages 2)\n",
		"(TCP)\n",
	)

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+short", "example.test", "IXFR=1")
	if c := strings.Count(out.stdout.String(), "\n"); c != 4 {
		t.Errorf("IXFR +short gave %d lines:\n%s", c, out.stdout.String())
	}

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "refused.test", "AXFR")
	mustContain(t, out.stdout.String(), "; Transfer failed.")

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", "+tls", "example.test", "AXFR"); code != ExitUsage {
		t.Errorf("AXFR over TLS exit = %d", code)
	}

	// Nothing listening on TCP.
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().(*net.TCPAddr).Port
	l.Close()
	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(dead), "+time=1", "example.test", "AXFR"); code != ExitNoReply {
		t.Errorf("AXFR to dead server exit = %d", code)
	}
}

func startTLSServer(t *testing.T, cert tls.Certificate) int {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: l, Net: "tcp-tls", Handler: exampleHandler()}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().(*net.TCPAddr).Port
}

func TestMainDNSOverTLS(t *testing.T) {
	cert, certPEM, pool := selfSignedCert(t)
	p := startTLSServer(t, cert)

	// Opportunistic (unverified) like dig's +tls.
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+tls", "www.example.test")
	mustContain(t, out.stdout.String(), "192.0.2.1", "(TLS)\n")

	// Verified with a hostname and custom roots.
	out = testOut{}
	env := testEnv(&out)
	env.TLSConfig = &tls.Config{RootCAs: pool}
	runDig(t, env, &out, "@127.0.0.1", port(p), "+tls-hostname=dns.test", "+short", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("verified DoT output %q", out.stdout.String())
	}

	// Verified against a CA file.
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	out = testOut{}
	env = testEnv(&out)
	env.ReadFile = os.ReadFile
	runDig(t, env, &out, "@127.0.0.1", port(p), "+tls-ca="+caFile, "+short", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("CA-file DoT output %q", out.stdout.String())
	}

	// Wrong hostname must fail verification.
	out = testOut{}
	env = testEnv(&out)
	env.TLSConfig = &tls.Config{RootCAs: pool}
	if code := runDig(t, env, &out, "@127.0.0.1", port(p), "+tls-hostname=wrong.test", "+tries=1", "www.example.test"); code != ExitNoReply {
		t.Errorf("bad hostname exit = %d", code)
	}
	mustContain(t, out.stdout.String(), "communications error", "certificate")

	// Unreadable / empty CA files.
	out = testOut{}
	env = testEnv(&out)
	env.ReadFile = os.ReadFile
	runDig(t, env, &out, "@127.0.0.1", port(p), "+tls-ca="+filepath.Join(t.TempDir(), "nope.pem"), "+tries=1", "www.example.test")
	mustContain(t, out.stdout.String(), "reading CA file")
	empty := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(empty, []byte("nothing"), 0o600)
	out = testOut{}
	runDig(t, env, &out, "@127.0.0.1", port(p), "+tls-ca="+empty, "+tries=1", "www.example.test")
	mustContain(t, out.stdout.String(), "no certificates found")
}

func dohHandler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		var wire []byte
		var err error
		switch r.Method {
		case http.MethodGet:
			wire, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		case http.MethodPost:
			if r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "bad content type", http.StatusUnsupportedMediaType)
				return
			}
			wire, err = io.ReadAll(r.Body)
		}
		req := new(dns.Msg)
		if err != nil || req.Unpack(wire) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.Id != 0 {
			t.Errorf("DoH request id = %d, want 0", req.Id)
		}
		if !strings.HasPrefix(r.Host, "example.com:") && !strings.HasPrefix(r.Host, "127.0.0.1") {
			t.Errorf("unexpected Host header %q", r.Host)
		}
		if strings.Contains(r.URL.RawQuery, "garbage") {
			_, _ = w.Write([]byte{1, 2, 3})
			return
		}
		resp, _ := exampleZone(req, false).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	})
}

func TestMainDNSOverHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(dohHandler(t))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	var out testOut
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", "-p", portStr, "+https", "www.example.test")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	mustContain(t, out.stdout.String(), "192.0.2.1", "(HTTPS)\n")

	out = testOut{}
	env := testEnv(&out)
	env.TLSConfig = &tls.Config{RootCAs: pool}
	runDig(t, env, &out, "@127.0.0.1", "-p", portStr, "+https-get", "+tls-hostname=example.com", "+short", "-b", "127.0.0.1", "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf("DoH GET output %q", out.stdout.String())
	}

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", "-p", portStr, "+https=/wrong", "+tries=1", "www.example.test"); code != ExitNoReply {
		t.Errorf("wrong path exit = %d", code)
	}
	mustContain(t, out.stdout.String(), "HTTP error 404")

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@127.0.0.1", "-p", portStr, "+https=/dns-query?garbage=1", "+tries=1", "www.example.test")
	mustContain(t, out.stdout.String(), "bad DNS response")
}

func TestMainTrace(t *testing.T) {
	resolver := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		q := r.Question[0]
		switch {
		case q.Name == "." && q.Qtype == dns.TypeNS:
			m.Answer = []dns.RR{mustRR(". 518400 IN NS a.root.test.")}
			m.Extra = []dns.RR{mustRR("a.root.test. 518400 IN A 127.0.0.2")}
		case q.Name == "ns.example.test." && q.Qtype == dns.TypeA:
			m.Answer = []dns.RR{mustRR("ns.example.test. 300 IN A 127.0.0.4")}
		}
		_ = w.WriteMsg(m)
	})
	root := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.RecursionDesired {
			t.Error("trace sent RD to root")
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Ns = []dns.RR{mustRR("test. 172800 IN NS ns.tld.test.")}
		m.Extra = []dns.RR{mustRR("ns.tld.test. 172800 IN A 127.0.0.3"), mustRR("ns.tld.test. 172800 IN AAAA ::1")}
		_ = w.WriteMsg(m)
	})
	tld := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		// Referral without glue, so dig has to resolve ns.example.test itself.
		m.Ns = []dns.RR{mustRR("example.test. 86400 IN NS ns.example.test."), mustRR("unrelated.zone. 86400 IN NS ns.other.")}
		_ = w.WriteMsg(m)
	})
	auth := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(exampleZone(r, isUDP(w)))
	})
	// A forwarder that refuses to list the root servers (like many VPN resolvers).
	noRootResolver := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		if r.Question[0].Name == "ns.example.test." && r.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{mustRR("ns.example.test. 300 IN A 127.0.0.4")}
		}
		_ = w.WriteMsg(m)
	})
	p := startServersSamePort(t, map[string]dns.Handler{"127.0.0.1": resolver, "127.0.0.2": root, "127.0.0.3": tld, "127.0.0.4": auth, "127.0.0.5": noRootResolver})

	var out testOut
	code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+trace", "-4", "www.example.test")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	ps := strconv.Itoa(p)
	mustContain(t, out.stdout.String(),
		".\t\t\t518400\tIN\tNS\ta.root.test.\n",
		";; Received ", "from 127.0.0.1#"+ps+"(127.0.0.1)",
		"test.\t\t\t172800\tIN\tNS\tns.tld.test.\n",
		"from 127.0.0.2#"+ps+"(a.root.test)",
		"example.test.\t\t86400\tIN\tNS\tns.example.test.\n",
		"from 127.0.0.3#"+ps+"(ns.tld.test)",
		"www.example.test.\t300\tIN\tA\t192.0.2.1\n",
		"from 127.0.0.4#"+ps+"(ns.example.test)",
	)

	// Resolver without root NS: fall back to root hints.
	out = testOut{}
	env := testEnv(&out)
	env.RootHints = []dns.RR{mustRR(". 518400 IN NS a.root.test."), mustRR("a.root.test. 518400 IN A 127.0.0.2")}
	if code := runDig(t, env, &out, "@127.0.0.5", port(p), "+trace", "-4", "www.example.test"); code != ExitOK {
		t.Errorf("root-hints trace exit = %d", code)
	}
	mustContain(t, out.stdout.String(),
		";; resolver returned no root servers; using built-in root hints\n.\t\t\t518400\tIN\tNS\ta.root.test.\n",
		"from 127.0.0.2#"+ps+"(a.root.test)",
		"www.example.test.\t300\tIN\tA\t192.0.2.1\n",
	)

	// NXDOMAIN at the authoritative server ends the trace normally.
	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+trace", "-4", "nope.example.test"); code != ExitOK {
		t.Errorf("NXDOMAIN trace exit = %d", code)
	}
}

func TestTraceFailures(t *testing.T) {
	// The resolver gives no root servers.
	empty := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	p := startServer(t, empty)
	var out testOut
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+trace", "x.test"); code != ExitNoReply {
		t.Errorf("no root NS exit = %d", code)
	}
	mustContain(t, out.stdout.String(), "no name servers found")

	// Root NS names that can't be resolved.
	noglue := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if r.Question[0].Qtype == dns.TypeNS {
			m.Answer = []dns.RR{mustRR(". 1 IN NS a.root.test.")}
		}
		_ = w.WriteMsg(m)
	})
	p = startServer(t, noglue)
	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+trace", "x.test"); code != ExitNoReply {
		t.Errorf("unresolvable root exit = %d", code)
	}
	mustContain(t, out.stdout.String(), "couldn't get address for 'a.root.test'")

	// Resolver unreachable.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "@127.0.0.1", port(pc.LocalAddr().(*net.UDPAddr).Port), "+trace", "+time=1", "+tries=1", "x.test"); code != ExitNoReply {
		t.Errorf("unreachable resolver exit = %d", code)
	}
}

func TestReferral(t *testing.T) {
	m := new(dns.Msg)
	m.Ns = []dns.RR{
		mustRR("com. 1 IN NS a.gtld.test."),
		mustRR("com. 1 IN NS b.gtld.test."),
		mustRR("example.com. 1 IN NS ns.deeper.test."), // different zone, ignored after first
		mustRR("org. 1 IN NS a.org.test."),             // not a parent of qname
		mustRR("com. 1 IN DS 1 8 2 abcd"),
	}
	names, zone := referral(m, "www.example.com.", ".")
	if zone != "com." || len(names) != 2 {
		t.Errorf("referral = %v %q", names, zone)
	}
	if names, _ := referral(m, "www.example.com.", "example.com."); names != nil {
		t.Errorf("upward referral accepted: %v", names)
	}
}

func TestMainBatchFile(t *testing.T) {
	p := startServer(t, exampleHandler())
	dir := t.TempDir()
	batch := filepath.Join(dir, "batch.txt")
	content := "# comment\nwww.example.test\n\nexample.test MX\n+bogus-option\n"
	if err := os.WriteFile(batch, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	var out testOut
	env := testEnv(&out)
	env.ReadFile = os.ReadFile
	code := runDig(t, env, &out, "+short", "@127.0.0.1", port(p), "-f", batch)
	if code != ExitUsage {
		t.Errorf("batch with a bad line exit = %d, want %d", code, ExitUsage)
	}
	if out.stdout.String() != "192.0.2.1\n10 mail.example.test.\n" {
		t.Errorf("batch output %q", out.stdout.String())
	}
	mustContain(t, out.stderr.String(), "invalid query option: +bogus-option")

	out = testOut{}
	env = testEnv(&out)
	env.ReadFile = os.ReadFile
	if code := runDig(t, env, &out, "-f", filepath.Join(dir, "missing.txt")); code != ExitBatch {
		t.Errorf("missing batch file exit = %d", code)
	}
}

func TestMainDigrc(t *testing.T) {
	p := startServer(t, exampleHandler())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".digrc"), []byte("# defaults\n+short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out testOut
	env := testEnv(&out)
	env.ReadFile = os.ReadFile
	env.HomeDir = func() (string, error) { return dir, nil }
	runDig(t, env, &out, "@127.0.0.1", port(p), "www.example.test")
	if out.stdout.String() != "192.0.2.1\n" {
		t.Errorf(".digrc not applied: %q", out.stdout.String())
	}

	out = testOut{}
	runDig(t, env, &out, "-r", "@127.0.0.1", port(p), "www.example.test")
	if !strings.Contains(out.stdout.String(), ";; ANSWER SECTION:") {
		t.Errorf("-r should ignore .digrc:\n%s", out.stdout.String())
	}
}

func TestMainHelpVersionAndUsageErrors(t *testing.T) {
	var out testOut
	if code := runDig(t, testEnv(&out), &out, "-h"); code != ExitOK {
		t.Errorf("-h exit %d", code)
	}
	mustContain(t, out.stdout.String(), "Usage:  dig [@global-server]", "%USERPROFILE%")

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "-v"); code != ExitOK {
		t.Errorf("-v exit %d", code)
	}
	mustContain(t, out.stderr.String(), "windig 1.2.3-test")

	out = testOut{}
	if code := runDig(t, testEnv(&out), &out, "+frobnicate"); code != ExitUsage {
		t.Errorf("bad option exit %d", code)
	}
	mustContain(t, out.stderr.String(), "invalid query option: +frobnicate", "dig -h")
}

func TestMainNoCmdAndMultipleBanners(t *testing.T) {
	p := startServer(t, exampleHandler())
	var out testOut
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "www.example.test", "example.test", "mx")
	s := out.stdout.String()
	if c := strings.Count(s, "; <<>> windig"); c != 2 {
		t.Errorf("banners = %d", c)
	}
	if c := strings.Count(s, ";; global options: +cmd"); c != 1 {
		t.Errorf("global options lines = %d", c)
	}

	out = testOut{}
	runDig(t, testEnv(&out), &out, "@127.0.0.1", port(p), "+nocmd", "+nostats", "www.example.test")
	if strings.Contains(out.stdout.String(), "<<>>") || strings.Contains(out.stdout.String(), "Query time") {
		t.Errorf("+nocmd/+nostats ignored:\n%s", out.stdout.String())
	}
}

func TestDescribeErr(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{os.ErrDeadlineExceeded, "timed out"},
		{context.DeadlineExceeded, "timed out"},
		{errors.New("wsarecv: An existing connection was forcibly closed by the remote host."), "connection refused"},
		{errors.New("connectex: No connection could be made because the target machine actively refused it."), "connection refused"},
		{errors.New("something else"), "something else"},
	}
	for _, tt := range tests {
		if got := describeErr(tt.err); got != tt.want {
			t.Errorf("describeErr(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

func TestServerHelpers(t *testing.T) {
	if !(server{ip: "192.0.2.1"}).isIPv4() || (server{ip: "fe80::1%12"}).isIPv4() {
		t.Error("isIPv4 wrong")
	}
	if got := (server{ip: "2001:db8::1"}).addr(53); got != "[2001:db8::1]:53" {
		t.Errorf("addr = %q", got)
	}
}

func TestDefaultEnvFill(t *testing.T) {
	env := DefaultEnv("")
	env.fill()
	if env.Stdout == nil || env.Stderr == nil || env.Now == nil || env.SystemServers == nil || env.LookupHost == nil ||
		env.ReadFile == nil || env.HomeDir == nil || env.NewID == nil || env.Version != "dev" {
		t.Errorf("fill left fields unset: %+v", env)
	}
	if len(env.RootHints) != 39 {
		t.Errorf("built-in root hints = %d records, want 13 NS + 13 A + 13 AAAA", len(env.RootHints))
	}
	if env.NewID() == env.NewID() && env.NewID() == env.NewID() {
		t.Error("NewID looks constant")
	}
	if c := randomCookie(); len(c) != 16 {
		t.Errorf("randomCookie = %q", c)
	}
}

func TestReadDigrcMissingHome(t *testing.T) {
	env := Env{HomeDir: func() (string, error) { return "", nil }}
	if readDigrc(&env) != nil {
		t.Error("expected no args without a home directory")
	}
}
