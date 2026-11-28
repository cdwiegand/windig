# windig

A native Windows port of the `dig` DNS lookup utility, written in Go. It ships as a
single self-contained `dig.exe` (no DLLs, no BIND install) and aims to look and
behave like ISC's `dig`, so the commands and output you know from Linux work on Windows.

```text
PS> dig example.com

; <<>> windig 1.0.0 <<>> example.com
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 41497
;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
;; QUESTION SECTION:
;example.com.			IN	A

;; ANSWER SECTION:
example.com.		48	IN	A	104.20.23.154
example.com.		48	IN	A	172.66.147.243

;; Query time: 20 msec
;; SERVER: 192.168.1.1#53(192.168.1.1) (UDP)
;; WHEN: Fri Nov 27 19:58:13 MST 2026
;; MSG SIZE  rcvd: 72
```

## Install

With [winget](https://learn.microsoft.com/windows/package-manager/winget/) (once the package is published):

```powershell
winget install WiegandTech.Dig
```

Or download `dig_<version>_windows_<arch>.exe` from the
[releases page](https://github.com/cdwiegand/windig/releases), rename it to `dig.exe`
and put it somewhere on your `PATH`.

Or build it yourself with Go 1.26 or newer:

```powershell
go install github.com/cdwiegand/windig/cmd/dig@latest
```

## Usage

```text
dig [@server] [-b address] [-c class] [-f file] [-k keyfile] [-p port] [-q name]
    [-t type] [-x addr] [-y [hmac:]name:key] [-4] [-6] [-r] [-u] [name] [type] [class] [+queryopt...]
```

Common examples:

```powershell
dig example.com MX                 # MX records via your system DNS servers
dig '@1.1.1.1' example.com AAAA    # ask a specific server
dig +short example.com             # just the answers
dig -x 8.8.8.8                     # reverse lookup
dig +trace example.com             # follow the delegation from the root
dig +tls '@1.1.1.1' example.com    # DNS over TLS
dig +https '@dns.google' example.com   # DNS over HTTPS
dig '@ns1.example.com' example.com AXFR  # zone transfer
dig +noall +answer example.com NS  # only the answer section
```

> **PowerShell tip:** PowerShell treats a bare `@word` as splatting, so quote the
> server: `dig '@1.1.1.1' example.com`. `cmd.exe` doesn't need quotes.

Without `@server`, windig uses the DNS servers configured on your active network
adapters, in the order Windows reports them, just as `dig` reads `/etc/resolv.conf` on Linux.
Defaults from `%USERPROFILE%\.digrc` are applied first (one or more options per line;
skip them with `-r`).

### Supported options

| Option | Meaning |
| --- | --- |
| `-4` / `-6` | Use IPv4 / IPv6 only |
| `-b addr[#port]` | Bind to a source address |
| `-c class`, `-t type`, `-q name` | Set class, type or name explicitly (`-t ixfr=N` for IXFR) |
| `-f file` | Batch mode: one query per line |
| `-k file` / `-y [hmac:]name:secret` | TSIG-sign queries (hmac-sha1/224/256/384/512) |
| `-p port` | Server port |
| `-x addr` | Reverse lookup (IPv4 or IPv6) |
| `-u` | Show query time in microseconds |
| `-r` | Don't read `.digrc` |
| `-h`, `-v` | Help, version |
| `+[no]short`, `+[no]identify` | Terse answers (optionally with the responding server) |
| `+[no]all`, `+[no]cmd`, `+[no]comments`, `+[no]question`, `+[no]answer`, `+[no]authority`, `+[no]additional`, `+[no]stats` | Control which parts are shown |
| `+[no]ttlid`, `+[no]ttlunits`, `+[no]class` | Control how records are shown |
| `+[no]qr` | Show the query before sending it |
| `+[no]tcp` (`+vc`), `+[no]ignore` | Use TCP; don't retry over TCP when truncated |
| `+[no]tls`, `+tls-ca[=file]`, `+tls-hostname=name` | DNS over TLS (port 853) |
| `+[no]https[=/path]`, `+[no]https-get` | DNS over HTTPS (port 443, POST or GET) |
| `+time=N`, `+tries=N`, `+retry=N` | Timeout and retries |
| `+[no]recurse`, `+[no]aaflag`, `+[no]adflag`, `+[no]cdflag` | Header flags |
| `+[no]dnssec`, `+[no]edns[=N]`, `+bufsize=N`, `+[no]nsid`, `+[no]cookie[=hex]`, `+subnet=addr/len` | EDNS options |
| `+[no]fail` | `+nofail` tries the next server after SERVFAIL |
| `+[no]trace` | Iterative trace from the root servers |

Like `dig`, options may be abbreviated to any unique prefix (`+sho`, `+noaddit`), options
before the first name apply to every query, and options after a name apply only to that
query. Several queries can go on one command line.

Exit codes match `dig`: `0` success (including NXDOMAIN), `1` usage error, `8` batch file
couldn't be opened, `9` no reply from any server, `10` internal error.

### Differences from ISC dig

* `+tls` and `+https` don't verify the server certificate unless you give `+tls-ca`
  or `+tls-hostname`. This matches dig's opportunistic behavior. With verification on,
  the Windows certificate store is used unless you pass `+tls-ca=file`.
* `+trace` falls back to built-in IANA root hints when your resolver won't answer
  `. NS` (common with VPN/MagicDNS forwarders) and prints a note when it does.
* `+multiline`, `+nssearch`, `+sigchase`, IDN conversion and `+search` aren't implemented.
* Zone transfers are supported over TCP only (not XoT).

## Development

```powershell
go test ./...                          # unit + local-server integration tests (offline)
$env:WINDIG_LIVE_TESTS = '1'; go test -run Live -v ./internal/dig   # real-internet checks
./scripts/build.ps1 -Version 1.0.0     # dist/ zips + bare exes for amd64, arm64, 386
```

The tests start real UDP, TCP, DoT and DoH servers on loopback, so every transport,
`+trace`, AXFR/IXFR, TSIG, batch mode and `.digrc` handling is exercised end to end
without network access.

Releases are cut by pushing a `vX.Y.Z` tag. The release workflow runs the tests,
builds every architecture, publishes a GitHub release and generates the winget manifests.

## License

MIT. See [LICENSE](LICENSE). Bundled third-party code is listed in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
