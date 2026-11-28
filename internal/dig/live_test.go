package dig

import (
	"os"
	"strings"
	"testing"
)

// TestLiveNetwork queries real public resolvers. Run it with WINDIG_LIVE_TESTS=1.
func TestLiveNetwork(t *testing.T) {
	if os.Getenv("WINDIG_LIVE_TESTS") == "" {
		t.Skip("set WINDIG_LIVE_TESTS=1 to run queries against the internet")
	}
	// Public resolvers are reached over TCP/TLS/HTTPS because some networks
	// block outbound UDP/53 to anything but the configured resolver.
	cases := [][]string{
		{"example.com"},
		{"+short", "cloudflare.com", "A"},
		{"+tcp", "+short", "@8.8.8.8", "google.com", "MX"},
		{"+tls", "+short", "@1.1.1.1", "one.one.one.one"},
		{"+https", "+short", "@dns.google", "+tls-hostname=dns.google", "example.com", "AAAA"},
		{"+tcp", "+nsid", "@8.8.8.8", "+noall", "+comments", "google.com"},
		{"+trace", "+tcp", "-4", "example.com"},
	}
	for _, args := range cases {
		var out testOut
		env := DefaultEnv("live-test")
		env.Stdout, env.Stderr = &out.stdout, &out.stderr
		code := Main(args, env)
		t.Logf("dig %s => %d\n%s%s", strings.Join(args, " "), code, out.stdout.String(), out.stderr.String())
		if code != ExitOK || strings.TrimSpace(out.stdout.String()) == "" {
			t.Errorf("dig %s failed with exit %d", strings.Join(args, " "), code)
		}
	}
}
