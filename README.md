# go-ipv6-proxy

HTTP/HTTPS proxy that assigns a random IPv6 address from a configured subnet pool as the outbound source for every request.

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
# HTTP proxy only
./go-ipv6-proxy -b 0.0.0.0:51080 -i 2001:19f0:6001:48e4::/64

# HTTP + SOCKS5 proxy
./go-ipv6-proxy -b 0.0.0.0:51080 -s 0.0.0.0:1080 -i 2001:19f0:6001:48e4::/64

# Multiple subnets — source address drawn uniformly at random from all pools
./go-ipv6-proxy -b 0.0.0.0:51080 -s 0.0.0.0:1080 -i 2001:19f0:6001:48e4::/64 -i 2a14:1ec7:10f2:c4c6::/64
```

| Flag | Default | Description |
|------|---------|-------------|
| `-b` | `0.0.0.0:51080` | HTTP proxy listen address |
| `-s` | *(disabled)* | SOCKS5 listen address (optional; SOCKS5 disabled if not specified) |
| `-i` | *(required)* | IPv6 source subnet (CIDR). Repeatable — each `-i` adds a subnet to the pool. At least one is required. |

Each request (HTTP or SOCKS5) selects one subnet uniformly at random, then generates a random IPv6 address within it.

### SOCKS5 usage

```sh
# Verify IPv6 rotation via SOCKS5
curl --socks5-hostname 127.0.0.1:1080 ipv6.ip.sb

# UDP ASSOCIATE (requires curl ≥8.5 or a SOCKS5-capable UDP client)
```

**SOCKS5 behaviour:**
- Authentication: none (method 0x00 only)
- CONNECT: TCP tunnel via tcp6, same source rotation as HTTP CONNECT
- UDP ASSOCIATE: one random IPv6 source per association; client-facing relay binds IPv4 (`0.0.0.0`); upstream relay binds the selected IPv6
- BIND: not supported (REP 0x07)
- IPv4 CONNECT targets: rejected (REP 0x08) — tcp6-only policy applies

**UDP ASSOCIATE caveats:**
- Requires the same Linux prerequisites as HTTP (see below)
- Client-facing UDP relay is IPv4; SOCKS5 server must be on an IPv4-reachable address
- `BND.ADDR` in the reply is the TCP control connection's local IPv4 — behind NAT this may not be directly reachable
- 2 file descriptors per active UDP association; associations close after 60 s of inactivity
- UDP fragmentation (FRAG ≠ 0) is not supported — datagrams are silently dropped
- IPv4 upstream UDP targets (ATYP 0x01) are silently dropped

## Linux deployment prerequisites

These are identical to the Rust version and must be configured before running the proxy. When using multiple subnets, repeat the `ip route` and ndppd `rule` entries for each CIDR.

**1. Route each prefix to your interface:**
```sh
ip route add local 2001:19f0:6001:48e4::/64 dev enp1s0
# repeat for each -i subnet:
# ip route add local 2a14:1ec7:10f2:c4c6::/64 dev enp1s0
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
    # add a rule block for each additional -i subnet:
    # rule 2a14:1ec7:10f2:c4c6::/64 {
    #     static
    # }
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
