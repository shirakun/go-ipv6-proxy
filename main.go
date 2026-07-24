package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"
)

const (
	defaultBindAddr = "0.0.0.0:51080"
	defaultIPv6CIDR = "2001:19f0:6001:48e4::/64"
)

func main() {
	bindAddr := flag.String("b", defaultBindAddr, "proxy bind address")
	ipv6CIDR := flag.String("i", defaultIPv6CIDR, "IPv6 source CIDR")
	flag.Parse()

	ip, network, err := net.ParseCIDR(*ipv6CIDR)
	if err != nil {
		log.Fatalf("invalid IPv6 CIDR %q: %v", *ipv6CIDR, err)
	}
	if ip.To4() != nil {
		log.Fatalf("IPv4 CIDR %q is not supported", *ipv6CIDR)
	}

	prefixLen, addrBits := network.Mask.Size()
	if addrBits != 128 {
		log.Fatalf("CIDR %q does not have a 128-bit IPv6 mask", *ipv6CIDR)
	}

	var base [16]byte
	copy(base[:], network.IP.To16())

	// WriteTimeout must exceed dial + response-header budgets so a timed-out
	// upstream still leaves room to emit 504. CONNECT tunnels clear deadlines
	// after Hijack (see handleConnect).
	server := &http.Server{
		Addr:         *bindAddr,
		Handler:      &ProxyHandler{base: base, prefixLen: uint8(prefixLen)},
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Printf("listening on %s, IPv6 source pool %s", *bindAddr, network)
	log.Fatal(server.ListenAndServe())
}
