package dig

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const maxTraceDepth = 32

// queryServers sends q to each server in turn until one answers.
func (r *runner) queryServers(ctx context.Context, q *Query, servers []server) (*dns.Msg, server, time.Duration, bool) {
	m := r.buildMessage(q)
	for _, s := range servers {
		resp, rtt, _, err := r.exchangeWithRetry(ctx, q, m, s)
		if err == nil {
			return resp, s, rtt, true
		}
	}
	return nil, server{}, 0, false
}

func (r *runner) traceRecords(rrs []dns.RR, o *Options) {
	for _, rr := range rrs {
		if _, ok := rr.(*dns.OPT); ok {
			continue
		}
		fmt.Fprintln(r.env.Stdout, formatRR(rr, o))
	}
}

func (r *runner) traceReceived(resp *dns.Msg, s server, port int, rtt time.Duration) {
	fmt.Fprintf(r.env.Stdout, ";; Received %d bytes from %s#%d(%s) in %d ms\n\n",
		msgSize(resp), s.ip, port, s.name, rtt.Milliseconds())
}

// nsNames2RRs returns just the NS records from a set of hints.
func nsNames2RRs(rrs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if _, ok := rr.(*dns.NS); ok {
			out = append(out, rr)
		}
	}
	return out
}

// referral returns the delegated name servers if resp is a referral closer to qname than zone.
func referral(resp *dns.Msg, qname, zone string) ([]string, string) {
	var names []string
	next := ""
	for _, rr := range resp.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		z := ns.Hdr.Name
		if !dns.IsSubDomain(z, qname) || dns.CountLabel(z) <= dns.CountLabel(zone) {
			continue
		}
		if next == "" {
			next = z
		} else if !strings.EqualFold(next, z) {
			continue
		}
		names = append(names, ns.Ns)
	}
	return names, next
}

// nsAddresses finds addresses for name servers, preferring glue and IPv4.
func (r *runner) nsAddresses(ctx context.Context, names []string, glue []dns.RR, resolvers []server, o *Options) []server {
	var out []server
	for _, n := range names {
		display := strings.TrimSuffix(n, ".")
		for _, rr := range glue {
			if !strings.EqualFold(rr.Header().Name, n) {
				continue
			}
			switch a := rr.(type) {
			case *dns.A:
				if !o.IPv6Only {
					out = append(out, server{ip: a.A.String(), name: display})
				}
			case *dns.AAAA:
				if !o.IPv4Only {
					out = append(out, server{ip: a.AAAA.String(), name: display})
				}
			}
		}
	}
	if len(out) == 0 {
		// No glue: resolve name server names with the recursive resolver, one at a time.
		var types []uint16
		if !o.IPv6Only {
			types = append(types, dns.TypeA)
		}
		if !o.IPv4Only {
			types = append(types, dns.TypeAAAA)
		}
		for _, n := range names {
			for _, t := range types {
				lq := &Query{Name: n, Type: t, Class: dns.ClassINET, Opts: *o}
				lq.Opts.Recurse = true
				m := r.buildMessage(lq)
				for _, s := range resolvers {
					resp, _, _, err := r.exchange(ctx, lq, m, s)
					if err != nil {
						continue
					}
					for _, rr := range resp.Answer {
						switch a := rr.(type) {
						case *dns.A:
							out = append(out, server{ip: a.A.String(), name: strings.TrimSuffix(n, ".")})
						case *dns.AAAA:
							out = append(out, server{ip: a.AAAA.String(), name: strings.TrimSuffix(n, ".")})
						}
					}
					break
				}
			}
			if len(out) > 0 {
				break
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].isIPv4() && !out[j].isIPv4() })
	return out
}

func (r *runner) trace(ctx context.Context, q *Query, resolvers []server) int {
	o := q.Opts
	w := r.env.Stdout
	r.banner(q, len(resolvers))

	rootQ := &Query{Name: ".", Type: dns.TypeNS, Class: dns.ClassINET, Opts: o}
	rootQ.Opts.Recurse = true
	resp, s, rtt, ok := r.queryServers(ctx, rootQ, resolvers)
	if !ok {
		fmt.Fprintln(w, ";; no servers could be reached")
		return ExitNoReply
	}
	r.traceRecords(resp.Answer, &o)
	r.traceReceived(resp, s, o.port(), rtt)

	rootNS := func(rrs []dns.RR) []string {
		var names []string
		for _, rr := range rrs {
			if ns, ok := rr.(*dns.NS); ok && ns.Hdr.Name == "." {
				names = append(names, ns.Ns)
			}
		}
		return names
	}
	nsNames := rootNS(resp.Answer)
	glue := resp.Extra
	if len(nsNames) == 0 {
		// Some resolvers (e.g. VPN/MagicDNS forwarders) won't answer ". NS".
		fmt.Fprintln(w, ";; resolver returned no root servers; using built-in root hints")
		nsNames, glue = rootNS(r.env.RootHints), r.env.RootHints
		r.traceRecords(nsNames2RRs(r.env.RootHints), &o)
		fmt.Fprintln(w)
	}
	zone := "."
	for depth := 0; depth < maxTraceDepth; depth++ {
		if len(nsNames) == 0 {
			fmt.Fprintln(w, ";; no name servers found to continue the trace")
			return ExitNoReply
		}
		targets := r.nsAddresses(ctx, nsNames, glue, resolvers, &o)
		if len(targets) == 0 {
			fmt.Fprintf(w, ";; couldn't get address for '%s': not found\n", strings.TrimSuffix(nsNames[0], "."))
			return ExitNoReply
		}
		stepQ := &Query{Name: q.Name, Type: q.Type, Class: q.Class, Opts: o}
		stepQ.Opts.Recurse = false
		resp, s, rtt, ok = r.queryServers(ctx, stepQ, targets)
		if !ok {
			fmt.Fprintln(w, ";; no servers could be reached")
			return ExitNoReply
		}
		r.traceRecords(resp.Answer, &o)
		r.traceRecords(resp.Ns, &o)
		r.traceReceived(resp, s, o.port(), rtt)
		if len(resp.Answer) > 0 || resp.Rcode != dns.RcodeSuccess {
			return ExitOK
		}
		next, nextZone := referral(resp, q.Name, zone)
		if next == nil {
			return ExitOK
		}
		nsNames, glue, zone = next, resp.Extra, nextZone
	}
	fmt.Fprintln(w, ";; trace exceeded maximum delegation depth")
	return ExitOK
}
