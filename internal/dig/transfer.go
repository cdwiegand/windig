package dig

import (
	"context"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

func (r *runner) transfer(_ context.Context, q *Query, servers []server) int {
	o := &q.Opts
	w := r.env.Stdout
	if o.Transport == HTTPS || o.Transport == TLS {
		fmt.Fprintln(r.env.Stderr, "dig: zone transfers are only supported over TCP")
		return ExitUsage
	}
	r.banner(q, len(servers))
	m := new(dns.Msg)
	if q.Type == dns.TypeIXFR {
		m.SetIxfr(q.Name, q.IXFRSerial, ".", ".")
	} else {
		m.SetAxfr(q.Name)
	}
	m.Id = r.env.NewID()
	m.Question[0].Qclass = q.Class
	if key := r.cfg.TSIG; key != nil {
		m.SetTsig(key.Name, key.Algorithm, 300, r.env.Now().Unix())
	}
	for _, s := range servers {
		t := &dns.Transfer{DialTimeout: o.Timeout, ReadTimeout: o.Timeout, WriteTimeout: o.Timeout}
		if key := r.cfg.TSIG; key != nil {
			t.TsigSecret = map[string]string{key.Name: key.Secret}
		}
		start := time.Now()
		ch, err := t.In(m, s.addr(o.port()))
		if err != nil {
			fmt.Fprintf(w, ";; communications error to %s#%d: %s\n", s.ip, o.port(), describeErr(err))
			continue
		}
		records, messages, failed := 0, 0, false
		for env := range ch {
			if env.Error != nil {
				if !failed {
					fmt.Fprintln(w, "; Transfer failed.")
					fmt.Fprintf(r.env.Stderr, "dig: transfer from %s#%d: %v\n", s.ip, o.port(), env.Error)
				}
				failed = true
				continue
			}
			messages++
			for _, rr := range env.RR {
				records++
				if o.Short {
					fmt.Fprintln(w, rdata(rr))
				} else if o.Answer {
					fmt.Fprintln(w, formatRR(rr, o))
				}
			}
		}
		if o.Stats && !o.Short && !failed {
			fmt.Fprintf(w, ";; Query time: %s\n", queryTime(time.Since(start), o.Microseconds))
			fmt.Fprintf(w, ";; SERVER: %s#%d(%s) (TCP)\n", s.ip, o.port(), s.name)
			fmt.Fprintf(w, ";; WHEN: %s\n", r.env.Now().Format(whenLayout))
			fmt.Fprintf(w, ";; XFR size: %d records (messages %d)\n\n", records, messages)
		}
		return ExitOK
	}
	fmt.Fprintln(w, ";; no servers could be reached")
	return ExitNoReply
}
