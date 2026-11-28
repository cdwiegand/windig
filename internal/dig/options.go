// Package dig implements a DiG-compatible DNS lookup utility.
package dig

import "time"

// Transport selects how a query is sent to the server.
type Transport int

const (
	// UDP is classic DNS over UDP (falls back to TCP on truncation).
	UDP Transport = iota
	// TCP is DNS over TCP.
	TCP
	// TLS is DNS over TLS (RFC 7858).
	TLS
	// HTTPS is DNS over HTTPS (RFC 8484).
	HTTPS
)

func (t Transport) String() string {
	switch t {
	case TCP:
		return "TCP"
	case TLS:
		return "TLS"
	case HTTPS:
		return "HTTPS"
	}
	return "UDP"
}

func (t Transport) defaultPort() int {
	switch t {
	case TLS:
		return 853
	case HTTPS:
		return 443
	}
	return 53
}

// Options holds the per-query settings controlled by dig flags and +options.
type Options struct {
	Transport   Transport
	HTTPSPath   string
	HTTPSGet    bool
	TLSVerify   bool
	TLSHostname string
	TLSCAFile   string

	Ignore         bool // +ignore: don't retry over TCP when truncated
	FailOnServfail bool // +fail: don't try the next server after SERVFAIL

	Recurse bool
	DNSSEC  bool
	CD      bool
	AD      bool
	AA      bool

	EDNS        int // EDNS version; -1 disables EDNS
	BufSize     uint16
	NSID        bool
	Cookie      bool
	CookieValue string
	Subnet      string

	Timeout time.Duration
	Tries   int

	Short      bool
	Identify   bool
	Cmd        bool
	Comments   bool
	Question   bool
	Answer     bool
	Authority  bool
	Additional bool
	Stats      bool
	TTLID      bool
	ClassID    bool
	TTLUnits   bool
	QR         bool
	Trace      bool

	IPv4Only     bool
	IPv6Only     bool
	SourceAddr   string
	Port         int
	Microseconds bool
}

// DefaultOptions returns the settings dig uses when no options are given.
func DefaultOptions() Options {
	return Options{
		Transport:      UDP,
		HTTPSPath:      "/dns-query",
		FailOnServfail: true,
		Recurse:        true,
		AD:             true,
		EDNS:           0,
		BufSize:        1232,
		Timeout:        5 * time.Second,
		Tries:          3,
		Cmd:            true,
		Comments:       true,
		Question:       true,
		Answer:         true,
		Authority:      true,
		Additional:     true,
		Stats:          true,
		TTLID:          true,
		ClassID:        true,
	}
}

func (o *Options) port() int {
	if o.Port > 0 {
		return o.Port
	}
	return o.Transport.defaultPort()
}

func (o *Options) enableEDNS() {
	if o.EDNS < 0 {
		o.EDNS = 0
	}
}

// Query is a single lookup to perform.
type Query struct {
	Name       string
	Type       uint16
	Class      uint16
	TypeSet    bool
	ClassSet   bool
	IXFRSerial uint32
	Server     string
	Opts       Options
	// Args are the command-line words that produced this query, echoed in the banner.
	Args []string
}

// TSIGKey is a transaction signature key given with -y or -k.
type TSIGKey struct {
	Name      string
	Algorithm string
	Secret    string
}

// Config is the fully parsed command line.
type Config struct {
	Queries   []*Query
	BatchFile string
	KeyFile   string
	TSIG      *TSIGKey
	Help      bool
	Version   bool
	NoDigrc   bool

	global       Options
	globalServer string
}
