package dig

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const whenLayout = "Mon Jan 02 15:04:05 MST 2006"

type printer struct {
	w io.Writer
	o *Options
}

// tabPad writes at least one tab, then more until the column reaches target.
func tabPad(b *strings.Builder, col, target int) int {
	b.WriteByte('\t')
	col = (col/8 + 1) * 8
	for col < target {
		b.WriteByte('\t')
		col += 8
	}
	return col
}

// ttlUnits renders a TTL like dig's +ttlunits (e.g. 1h30m).
func ttlUnits(ttl uint32) string {
	if ttl == 0 {
		return "0"
	}
	units := []struct {
		n uint32
		s string
	}{{604800, "w"}, {86400, "d"}, {3600, "h"}, {60, "m"}, {1, "s"}}
	var b strings.Builder
	for _, u := range units {
		if ttl >= u.n {
			b.WriteString(strconv.FormatUint(uint64(ttl/u.n), 10))
			b.WriteString(u.s)
			ttl %= u.n
		}
	}
	return b.String()
}

// tsigString renders a TSIG record like dig (miekg's String adds its own heading).
func tsigString(t *dns.TSIG) string {
	mac := t.MAC
	if b, err := hex.DecodeString(t.MAC); err == nil {
		mac = base64.StdEncoding.EncodeToString(b)
	}
	return fmt.Sprintf("%s\t%d\tANY\tTSIG\t%s %d %d %d %s %d %s %d",
		t.Hdr.Name, t.Hdr.Ttl, t.Algorithm, t.TimeSigned, t.Fudge, t.MACSize, mac, t.OrigId, rcodeString(int(t.Error)), t.OtherLen)
}

// splitRR splits an RR's presentation format into name, ttl, class, type and rdata.
func splitRR(rr dns.RR) ([]string, bool) {
	s := ""
	if t, ok := rr.(*dns.TSIG); ok {
		s = tsigString(t)
	} else {
		s = rr.String()
	}
	parts := strings.SplitN(s, "\t", 5)
	return parts, len(parts) == 5
}

// rdata returns just the record data, as printed by +short.
func rdata(rr dns.RR) string {
	if parts, ok := splitRR(rr); ok {
		return parts[4]
	}
	return rr.String()
}

// formatRR renders a resource record with dig's column alignment.
func formatRR(rr dns.RR, o *Options) string {
	parts, ok := splitRR(rr)
	if !ok {
		return rr.String()
	}
	var b strings.Builder
	b.WriteString(parts[0])
	col := tabPad(&b, len(parts[0]), 24)
	if o.TTLID {
		ttl := parts[1]
		if o.TTLUnits {
			ttl = ttlUnits(rr.Header().Ttl)
		}
		b.WriteString(ttl)
		tabPad(&b, col+len(ttl), 32)
	}
	if o.ClassID {
		b.WriteString(parts[2])
		b.WriteByte('\t')
	}
	b.WriteString(parts[3])
	b.WriteByte('\t')
	b.WriteString(parts[4])
	return b.String()
}

func formatQuestion(q dns.Question, o *Options) string {
	var b strings.Builder
	b.WriteByte(';')
	b.WriteString(q.Name)
	tabPad(&b, len(q.Name)+1, 24)
	if o.TTLID {
		b.WriteByte('\t')
	}
	if o.ClassID {
		b.WriteString(dns.Class(q.Qclass).String())
		b.WriteByte('\t')
	}
	b.WriteString(dns.Type(q.Qtype).String())
	return b.String()
}

func flagString(m *dns.Msg) string {
	var f []string
	add := func(on bool, s string) {
		if on {
			f = append(f, s)
		}
	}
	add(m.Response, "qr")
	add(m.Authoritative, "aa")
	add(m.Truncated, "tc")
	add(m.RecursionDesired, "rd")
	add(m.RecursionAvailable, "ra")
	add(m.AuthenticatedData, "ad")
	add(m.CheckingDisabled, "cd")
	return strings.Join(f, " ")
}

func rcodeString(rc int) string {
	if s, ok := dns.RcodeToString[rc]; ok {
		return s
	}
	return "RESERVED" + strconv.Itoa(rc)
}

func opcodeString(op int) string {
	if s, ok := dns.OpcodeToString[op]; ok {
		return s
	}
	return "RESERVED" + strconv.Itoa(op)
}

func (p *printer) header(m *dns.Msg) {
	fmt.Fprintf(p.w, ";; ->>HEADER<<- opcode: %s, status: %s, id: %d\n", opcodeString(m.Opcode), rcodeString(m.Rcode), m.Id)
	flags := flagString(m)
	if flags != "" {
		flags = " " + flags
	}
	fmt.Fprintf(p.w, ";; flags:%s; QUERY: %d, ANSWER: %d, AUTHORITY: %d, ADDITIONAL: %d\n",
		flags, len(m.Question), len(m.Answer), len(m.Ns), len(m.Extra))
}

func printableASCII(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			c = '.'
		}
		out[i] = c
	}
	return string(out)
}

func spacedHex(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, " ")
}

func (p *printer) opt(opt *dns.OPT) {
	fmt.Fprintln(p.w, ";; OPT PSEUDOSECTION:")
	flags := ""
	if opt.Do() {
		flags = " do"
	}
	fmt.Fprintf(p.w, "; EDNS: version: %d, flags:%s; udp: %d\n", opt.Version(), flags, opt.UDPSize())
	for _, e := range opt.Option {
		switch e := e.(type) {
		case *dns.EDNS0_NSID:
			b, err := hex.DecodeString(e.Nsid)
			if err != nil {
				fmt.Fprintf(p.w, "; NSID: %s\n", e.Nsid)
				continue
			}
			fmt.Fprintf(p.w, "; NSID: %s (\"%s\")\n", spacedHex(b), printableASCII(b))
		case *dns.EDNS0_COOKIE:
			fmt.Fprintf(p.w, "; COOKIE: %s\n", e.Cookie)
		case *dns.EDNS0_SUBNET:
			fmt.Fprintf(p.w, "; CLIENT-SUBNET: %s/%d/%d\n", e.Address, e.SourceNetmask, e.SourceScope)
		case *dns.EDNS0_EDE:
			name := dns.ExtendedErrorCodeToString[e.InfoCode]
			if name == "" {
				name = "Unknown"
			}
			if e.ExtraText != "" {
				fmt.Fprintf(p.w, "; EDE: %d (%s): (%s)\n", e.InfoCode, name, e.ExtraText)
			} else {
				fmt.Fprintf(p.w, "; EDE: %d (%s)\n", e.InfoCode, name)
			}
		case *dns.EDNS0_PADDING:
			fmt.Fprintf(p.w, "; PAD: (%d bytes)\n", len(e.Padding))
		case *dns.EDNS0_LOCAL:
			fmt.Fprintf(p.w, "; OPT=%d: %s (\"%s\")\n", e.Code, spacedHex(e.Data), printableASCII(e.Data))
		default:
			fmt.Fprintf(p.w, "; OPT=%d: %s\n", e.Option(), e.String())
		}
	}
}

func (p *printer) section(title string, rrs []dns.RR) {
	if len(rrs) == 0 {
		return
	}
	if p.o.Comments {
		fmt.Fprintf(p.w, ";; %s:\n", title)
	}
	for _, rr := range rrs {
		fmt.Fprintln(p.w, formatRR(rr, p.o))
	}
	if p.o.Comments {
		fmt.Fprintln(p.w)
	}
}

// message prints a DNS message the way dig does. sending selects the +qr layout.
func (p *printer) message(m *dns.Msg, sending bool) {
	o := p.o
	if o.Comments {
		if sending {
			fmt.Fprintln(p.w, ";; Sending:")
		} else {
			fmt.Fprintln(p.w, ";; Got answer:")
		}
		p.header(m)
		if !sending && m.RecursionDesired && !m.RecursionAvailable {
			fmt.Fprintln(p.w, ";; WARNING: recursion requested but not available")
		}
		fmt.Fprintln(p.w)
		if opt := m.IsEdns0(); opt != nil {
			p.opt(opt)
		}
	}
	if o.Question && len(m.Question) > 0 {
		if o.Comments {
			fmt.Fprintln(p.w, ";; QUESTION SECTION:")
		}
		for _, q := range m.Question {
			fmt.Fprintln(p.w, formatQuestion(q, o))
		}
		if o.Comments {
			fmt.Fprintln(p.w)
		}
	}
	if o.Answer {
		p.section("ANSWER SECTION", m.Answer)
	}
	if o.Authority {
		p.section("AUTHORITY SECTION", m.Ns)
	}
	if o.Additional {
		var extra, tsig []dns.RR
		for _, rr := range m.Extra {
			switch rr.(type) {
			case *dns.OPT:
			case *dns.TSIG:
				tsig = append(tsig, rr)
			default:
				extra = append(extra, rr)
			}
		}
		p.section("ADDITIONAL SECTION", extra)
		p.section("TSIG PSEUDOSECTION", tsig)
	}
}

func queryTime(rtt time.Duration, micro bool) string {
	if micro {
		return fmt.Sprintf("%d usec", rtt.Microseconds())
	}
	return fmt.Sprintf("%d msec", rtt.Milliseconds())
}

// msgSize estimates the wire size of a received message.
func msgSize(m *dns.Msg) int {
	c := m.Copy()
	c.Compress = true
	if b, err := c.Pack(); err == nil {
		return len(b)
	}
	return m.Len()
}

func (p *printer) stats(rtt time.Duration, s server, port int, proto Transport, when time.Time, size int) {
	fmt.Fprintf(p.w, ";; Query time: %s\n", queryTime(rtt, p.o.Microseconds))
	fmt.Fprintf(p.w, ";; SERVER: %s#%d(%s) (%s)\n", s.ip, port, s.name, proto)
	fmt.Fprintf(p.w, ";; WHEN: %s\n", when.Format(whenLayout))
	fmt.Fprintf(p.w, ";; MSG SIZE  rcvd: %d\n", size)
	fmt.Fprintln(p.w)
}

func (p *printer) short(m *dns.Msg, s server, rtt time.Duration) {
	for _, rr := range m.Answer {
		line := rdata(rr)
		if p.o.Identify {
			line += fmt.Sprintf(" from server %s in %d ms.", s.ip, rtt.Milliseconds())
		}
		fmt.Fprintln(p.w, line)
	}
}
