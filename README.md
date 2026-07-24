# go-ipv6-proxy

HTTP/HTTPS proxy that assigns a random IPv6 address from a configured subnet as the outbound source for every request.

Go port of [http-proxy-ipv6-pool](https://github.com/zu1k/http-proxy-ipv6-pool).

## Installation

Download a pre-built static binary for your architecture from the [Releases](https://github.com/shirakun/go-ipv6-proxy/releases) page:

```sh
# amd64 (x86-64)
wget https://github.com/shirakun/go-ipv6-proxy/releases/latest/download/go-ipv6-proxy-linux-amd64
chmod +x go-ipv6-proxy-linux-amd64

# arm64
wget https://github.com/shirakun/go-ipv6-proxy/releases/latest/download/go-ipv6-proxy-linux-arm64
chmod +x go-ipv6-proxy-linux-arm64

# Optional: install system-wide
sudo mv go-ipv6-proxy-linux-amd64 /usr/local/bin/go-ipv6-proxy
```

## Build

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o go-ipv6-proxy .
```

Requires Go 1.21+. Zero external dependencies.

## Usage

```sh
./go-ipv6-proxy -b 0.0.0.0:51080 -i 2001:19f0:6001:48e4::/64
```

| Flag | Default | Description |
|------|---------|-------------|
| `-b` | `0.0.0.0:51080` | Proxy listen address |
| `-i` | `2001:19f0:6001:48e4::/64` | IPv6 source subnet (CIDR) |

## Linux deployment prerequisites

These are identical to the Rust version and must be configured before running the proxy.

**1. Route the entire prefix to your interface:**
```sh
ip route add local 2001:19f0:6001:48e4::/64 dev enp1s0
```

**2. Allow binding non-local addresses:**
```sh
sysctl net.ipv6.ip_nonlocal_bind=1
```

**3. Install ndppd for IPv6 neighbor discovery:**
```sh
apt install ndppd
```

`/etc/ndppd.conf`:
```conf
route-ttl 30000

proxy enp1s0 {
    router no
    timeout 500
    ttl 30000

    rule 2001:19f0:6001:48e4::/64 {
        static
    }
}
```

```sh
service ndppd restart
```

**Verify** a few addresses are individually reachable before starting the proxy:
```sh
curl --interface 2001:19f0:6001:48e4::1 ipv6.ip.sb
curl --interface 2001:19f0:6001:48e4::2 ipv6.ip.sb
```

**Start the proxy and verify rotation:**
```sh
while true; do curl -x http://127.0.0.1:51080 ipv6.ip.sb; done
```

## Known differences from the Rust version

| | Rust | Go |
|---|---|---|
| HTTP header case | Preserved (`http1_title_case_headers`) | Normalised by `net/http` |
| Binary size | ~1–2 MB (strip + LTO) | ~5.5 MB (trimpath + -s -w) |
| IPv4 fallback | None (forced IPv6) | None (forced `tcp6`) |
| HTTP/2 CONNECT | Not supported | Not supported |
| Race detector | Always available | Requires CGO (`CGO_ENABLED=1` + GCC) |

## Tests

```sh
# Unit + integration tests
go test ./...

# Race detector (requires CGO + GCC)
CGO_ENABLED=1 go test -race ./...

# Fuzz the IPv6 address generator
go test -fuzz=FuzzCombineIPv6 -fuzztime=60s .
```

## Architecture

```
main.go         CLI parsing, CIDR validation, http.Server startup
proxy.go        ProxyHandler struct, ServeHTTP dispatch, helpers
ipv6.go         combineIPv6 (byte masking), randIPv6 (crypto/rand)
forward.go      handleForward: per-request Transport + tcp6 dial
connect.go      handleConnect: Hijacker + buffered-byte drain + tunnel
```

Every HTTP request creates an isolated `http.Transport` (`DisableKeepAlives: true`) with a freshly-selected random IPv6 as the local address. CONNECT tunnels dial upstream before hijacking, so errors are returned as proper HTTP status codes.
