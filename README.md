# FERG - Find Early Response Gadget

## What it does

FERG finds early-response gadgets as described by James Kettle in
https://portswigger.net/research/http1-must-die

It sends an HTTP POST with a `Content-Length` header but never sends the body.
A well-behaved server waits indefinitely for the body — an early-response gadget
replies immediately. These gadgets are useful for HTTP/1 desync attacks.

## Installation

```
go install github.com/honoki/ferg@latest
```

Or build from source:

```
git clone https://github.com/honoki/ferg
cd ferg
go build -o ferg .
```

## Usage

```
./ferg -u https://example.com/FUZZ -w wordlist.txt
```

### Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-u` | required | Target URL with `FUZZ` placeholder |
| `-w` | required | Wordlist path |
| `-t` | 40 | Concurrent threads |
| `-timeout` | auto | Early-response window (default: derived from RTT × 3, min 300ms) |
| `-mc` | all | Match only these status codes, comma-separated (e.g. `200,301`) |
| `-fc` | none | Filter out these status codes, comma-separated (e.g. `404`) |
| `-expect100` | off | Send `Expect: 100-continue` header — detects servers that respond early to this header specifically, rather than the classic pending-body gadget |

### Timeout

By default FERG measures the TCP+TLS handshake time to the target before
scanning and sets the early-response window to `RTT × 3` (minimum 300ms).
Pass `-timeout` to override.

## Known gadgets

* IIS: Reserved device names (`/con`, `/prn`, `/aux`, `/nul`, `/com1`-`/com9`,
`/lpt1`-`/lpt9`) trigger an early response on IIS regardless of method or body.

* `Expect: 100-continue`: Some servers (typically a WAF or reverse proxy in front of the origin) respond
with a final response to any POST that carries `Expect: 100-continue` without
waiting for the body. Enable with `-expect100`. This is a distinct behaviour
from the IIS reserved-name gadget and may or may not be exploitable depending
on the stack.

## Known false positives

**WAF blocking traffic** — A WAF that blocks a request (e.g. returning a 403
or a redirect to a captcha page) will do so immediately, before the body
arrives. Every blocked path will therefore appear as an early-response gadget.