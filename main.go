package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

const defaultBindAddr = "0.0.0.0:51080"

// subnetsFlag is a repeatable -i flag that accumulates validated IPv6 subnets.
type subnetsFlag []subnet

func (f subnetsFlag) String() string {
	parts := make([]string, len(f))
	for i, s := range f {
		mask := net.CIDRMask(int(s.prefixLen), 128)
		parts[i] = (&net.IPNet{IP: net.IP(s.base[:]), Mask: mask}).String()
	}
	return strings.Join(parts, ", ")
}

func (f *subnetsFlag) Set(raw string) error {
	ip, network, err := net.ParseCIDR(raw)
	if err != nil {
		return fmt.Errorf("invalid IPv6 CIDR %q: %w", raw, err)
	}
	if ip.To4() != nil {
		return fmt.Errorf("IPv4 CIDR %q is not supported", raw)
	}
	_, addrBits := network.Mask.Size()
	if addrBits != 128 {
		return fmt.Errorf("CIDR %q does not have a 128-bit IPv6 mask", raw)
	}

	var base [16]byte
	copy(base[:], network.IP.To16())
	prefixLen := uint8(func() int { p, _ := network.Mask.Size(); return p }())

	for _, existing := range *f {
		if existing.base == base && existing.prefixLen == prefixLen {
			return fmt.Errorf("duplicate IPv6 CIDR %q", network.String())
		}
	}

	*f = append(*f, subnet{base: base, prefixLen: prefixLen})
	return nil
}

func main() {
	bindAddr := flag.String("b", defaultBindAddr, "proxy bind address")
	socksAddr := flag.String("s", "", "SOCKS5 bind address (optional; SOCKS5 disabled if empty)")
	var subnets subnetsFlag
	flag.Var(&subnets, "i", "IPv6 source CIDR (repeatable; required)")
	flag.Parse()

	if len(subnets) == 0 {
		log.Fatal("at least one IPv6 source CIDR is required; specify -i <cidr>")
	}

	pool := []subnet(subnets)

	// WriteTimeout must exceed dial + response-header budgets so a timed-out
	// upstream still leaves room to emit 504. CONNECT tunnels clear deadlines
	// after Hijack (see handleConnect).
	httpServer := &http.Server{
		Addr:         *bindAddr,
		Handler:      &ProxyHandler{subnets: pool},
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	log.Printf("listening on %s, IPv6 source pools [%s]", *bindAddr, subnets.String())

	// errChan collects fatal errors from both listeners; the first error ends the process.
	errChan := make(chan error, 2)

	go func() { errChan <- httpServer.ListenAndServe() }()

	if *socksAddr != "" {
		ln, err := net.Listen("tcp4", *socksAddr)
		if err != nil {
			log.Fatalf("socks5 listen %s: %v", *socksAddr, err)
		}
		log.Printf("socks5 listening on %s", *socksAddr)
		s5 := &Socks5Server{subnets: pool}
		go func() {
			errChan <- s5.Serve(ln)
			ln.Close()
		}()
	}

	log.Fatal(<-errChan)
}
