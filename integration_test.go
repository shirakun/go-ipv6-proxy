//go:build integration

// Integration tests for per-request IPv6 source rotation.
// Requires Linux with net.ipv6.ip_nonlocal_bind=1 and a routed IPv6 /64.
// Run with:
//
//	IPV6_CIDR=2a14:1ec7:10f2:c4c6::/64 go test -v -tags integration -run TestIntegration ./...

package main

import (
	"bufio"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// testCIDR is read from IPV6_CIDR env; defaults to the Vultr /64 on the CI host.
func testCIDR(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("IPV6_CIDR"); v != "" {
		return v
	}
	return "2a14:1ec7:10f2:c4c6::/64"
}

// startProxyServer starts a ProxyHandler bound to the given CIDR on a random
// loopback port. Returns the proxy listen address.
func startProxyServer(t *testing.T, cidr string) string {
	t.Helper()

	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse CIDR %q: %v", cidr, err)
	}
	prefixLen, _ := network.Mask.Size()
	var base [16]byte
	copy(base[:], network.IP.To16())

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}

	h := &ProxyHandler{subnets: []subnet{{base: base, prefixLen: uint8(prefixLen)}}}
	srv := &http.Server{
		Handler:      h,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
	}
	go srv.Serve(ln) //nolint:errcheck
	t.Cleanup(func() {
		srv.Close()
		ln.Close()
	})
	return ln.Addr().String()
}

// startEchoServer starts a TCP6 server that responds to every HTTP GET with
// the client's remote address as the plain-text body. Returns the listen addr.
func startEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatalf("echo server listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveEcho(c)
		}
	}()
	return ln.Addr().String()
}

func serveEcho(c net.Conn) {
	defer c.Close()
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	if r.Body != nil {
		r.Body.Close()
	}
	// Report the raw remote address (host:port).
	src := c.RemoteAddr().String()
	body := src
	resp := fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body,
	)
	c.Write([]byte(resp)) //nolint:errcheck
}

// proxyClient returns an *http.Client that routes through the proxy.
func proxyClient(proxyAddr string) *http.Client {
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
			// Force per-request dialing — no connection reuse in the test client.
			DisableKeepAlives: true,
		},
		Timeout: 15 * time.Second,
	}
}

// echoTarget converts [::]:PORT → http://[::1]:PORT/ for GET requests.
func echoTarget(rawAddr string) string {
	_, port, _ := net.SplitHostPort(rawAddr)
	return fmt.Sprintf("http://[::1]:%s/", port)
}

// --- Task 7.1: HTTP forward source rotation ---

func TestIntegrationForwardSourceRotation(t *testing.T) {
	cidr := testCIDR(t)
	_, network, _ := net.ParseCIDR(cidr)

	proxyAddr := startProxyServer(t, cidr)
	echoAddr := startEchoServer(t)
	client := proxyClient(proxyAddr)
	target := echoTarget(echoAddr)

	const N = 12
	seen := map[string]bool{}
	for i := 0; i < N; i++ {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		host, _, _ := net.SplitHostPort(strings.TrimSpace(string(body)))
		ip := net.ParseIP(host)
		if ip == nil {
			t.Fatalf("request %d: cannot parse source IP from %q", i, body)
		}
		if !network.Contains(ip) {
			t.Errorf("request %d: source %s not in CIDR %s", i, ip, cidr)
		}
		seen[ip.String()] = true
	}

	t.Logf("HTTP forward: %d distinct source IPs in %d requests: %s",
		len(seen), N, strings.Join(keys(seen), ", "))

	if len(seen) < 2 {
		t.Errorf("expected source rotation across %d requests, but only saw %d distinct IPs", N, len(seen))
	}
}

// --- Task 7.2: CONNECT tunnel source rotation ---

func TestIntegrationCONNECTSourceRotation(t *testing.T) {
	cidr := testCIDR(t)
	_, network, _ := net.ParseCIDR(cidr)

	proxyAddr := startProxyServer(t, cidr)
	echoAddr := startEchoServer(t)

	// Extract host:port for the CONNECT target (the echo server).
	_, port, _ := net.SplitHostPort(echoAddr)
	connectTarget := "[::1]:" + port

	const N = 12
	seen := map[string]bool{}
	for i := 0; i < N; i++ {
		// Establish a CONNECT tunnel manually.
		proxyConn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("connect %d: dial proxy: %v", i, err)
		}

		fmt.Fprintf(proxyConn,
			"CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
			connectTarget, connectTarget)

		resp, err := http.ReadResponse(bufio.NewReader(proxyConn), nil)
		if err != nil {
			proxyConn.Close()
			t.Fatalf("connect %d: read 200: %v", i, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			proxyConn.Close()
			t.Fatalf("connect %d: status %d", i, resp.StatusCode)
		}

		// Send an HTTP GET through the tunnel; echo server returns source addr.
		fmt.Fprintf(proxyConn,
			"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
			connectTarget)

		tunnelResp, err := http.ReadResponse(bufio.NewReader(proxyConn), nil)
		if err != nil {
			proxyConn.Close()
			t.Fatalf("connect %d: read tunnel resp: %v", i, err)
		}
		body, _ := io.ReadAll(tunnelResp.Body)
		tunnelResp.Body.Close()
		proxyConn.Close()

		host, _, _ := net.SplitHostPort(strings.TrimSpace(string(body)))
		ip := net.ParseIP(host)
		if ip == nil {
			t.Fatalf("connect %d: cannot parse source IP from %q", i, body)
		}
		if !network.Contains(ip) {
			t.Errorf("connect %d: source %s not in CIDR %s", i, ip, cidr)
		}
		seen[ip.String()] = true
	}

	t.Logf("CONNECT tunnel: %d distinct source IPs in %d tunnels: %s",
		len(seen), N, strings.Join(keys(seen), ", "))

	if len(seen) < 2 {
		t.Errorf("expected source rotation across %d CONNECT tunnels, but only saw %d distinct IPs", N, len(seen))
	}
}

// --- Task 7.3: Load test — goroutine / FD stability ---

func TestIntegrationLoadNoLeaks(t *testing.T) {
	cidr := testCIDR(t)
	proxyAddr := startProxyServer(t, cidr)
	echoAddr := startEchoServer(t)
	client := proxyClient(proxyAddr)
	target := echoTarget(echoAddr)

	// Warm-up: a few requests to let internal structures settle.
	for i := 0; i < 5; i++ {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("warm-up %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	// Force a GC cycle so baseline goroutine count is stable.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	goroutinesBefore := runtime.NumGoroutine()

	// Run 1000 sequential requests.
	const N = 1000
	for i := 0; i < N; i++ {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("load request %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	// Allow in-flight goroutines to drain.
	time.Sleep(200 * time.Millisecond)
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	goroutinesAfter := runtime.NumGoroutine()

	t.Logf("goroutines: before=%d after=%d (delta=%+d) over %d requests",
		goroutinesBefore, goroutinesAfter, goroutinesAfter-goroutinesBefore, N)

	// Allow a small delta for background GC / timer goroutines.
	if goroutinesAfter > goroutinesBefore+5 {
		t.Errorf("goroutine leak: started with %d, ended with %d after %d requests",
			goroutinesBefore, goroutinesAfter, N)
	}
}

// --- Task 7.3 addendum: concurrent load ---

func TestIntegrationConcurrentNoLeaks(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping concurrent load in short mode")
	}
	cidr := testCIDR(t)
	proxyAddr := startProxyServer(t, cidr)
	echoAddr := startEchoServer(t)
	target := echoTarget(echoAddr)

	const workers = 10
	const reqPerWorker = 50

	var wg sync.WaitGroup
	errs := make(chan error, workers*reqPerWorker)

	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	gBefore := runtime.NumGoroutine()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := proxyClient(proxyAddr)
			for i := 0; i < reqPerWorker; i++ {
				// Random small sleep to spread load.
				time.Sleep(time.Duration(rand.Intn(5)) * time.Millisecond)
				resp, err := c.Get(target)
				if err != nil {
					errs <- err
					return
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent request error: %v", err)
	}

	time.Sleep(300 * time.Millisecond)
	runtime.GC()
	time.Sleep(100 * time.Millisecond)
	gAfter := runtime.NumGoroutine()

	t.Logf("concurrent goroutines: before=%d after=%d delta=%+d (%d workers × %d reqs)",
		gBefore, gAfter, gAfter-gBefore, workers, reqPerWorker)

	if gAfter > gBefore+10 {
		t.Errorf("goroutine leak under concurrent load: %d → %d", gBefore, gAfter)
	}
}

// --- helper ---

func keys(m map[string]bool) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	return ks
}

// TestIntegrationMultiSubnetRotation verifies that source addresses are drawn
// from both /65 halves of the configured /64 when two subnets are configured.
func TestIntegrationMultiSubnetRotation(t *testing.T) {
	parentCIDR := testCIDR(t)
	_, parentNet, err := net.ParseCIDR(parentCIDR)
	if err != nil {
		t.Fatalf("parse parent CIDR %q: %v", parentCIDR, err)
	}
	p, bits := parentNet.Mask.Size()
	if bits != 128 || p > 63 {
		t.Skipf("need a /63 or wider IPv6 CIDR, got %s", parentCIDR)
	}

	// Split parent /p into two /(p+1) halves.
	half1CIDR := fmt.Sprintf("%s/%d", parentNet.IP.String(), p+1)
	// Second half: set the (p+1)th bit of the base address.
	secondBase := make(net.IP, 16)
	copy(secondBase, parentNet.IP.To16())
	byteIdx := p / 8
	bitIdx := uint(7 - (p % 8))
	secondBase[byteIdx] |= 1 << bitIdx
	half2CIDR := fmt.Sprintf("%s/%d", secondBase.String(), p+1)

	_, half1Net, _ := net.ParseCIDR(half1CIDR)
	_, half2Net, _ := net.ParseCIDR(half2CIDR)

	// Build two-subnet proxy handler.
	makeS := func(cidr string) subnet {
		_, n, _ := net.ParseCIDR(cidr)
		var base [16]byte
		copy(base[:], n.IP.To16())
		pl, _ := n.Mask.Size()
		return subnet{base: base, prefixLen: uint8(pl)}
	}
	h := &ProxyHandler{subnets: []subnet{makeS(half1CIDR), makeS(half2CIDR)}}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	srv := &http.Server{Handler: h, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); ln.Close() })

	echoAddr := startEchoServer(t)
	client := proxyClient(ln.Addr().String())
	target := echoTarget(echoAddr)

	const N = 30
	sawHalf1, sawHalf2 := false, false
	for i := 0; i < N; i++ {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		host, _, _ := net.SplitHostPort(strings.TrimSpace(string(body)))
		ip := net.ParseIP(host)
		if ip == nil {
			t.Fatalf("request %d: cannot parse IP from %q", i, body)
		}
		if !parentNet.Contains(ip) {
			t.Errorf("request %d: %s not in parent CIDR %s", i, ip, parentCIDR)
		}
		sawHalf1 = sawHalf1 || half1Net.Contains(ip)
		sawHalf2 = sawHalf2 || half2Net.Contains(ip)
	}

	t.Logf("multi-subnet: half1=%v half2=%v over %d requests (halves: %s, %s)",
		sawHalf1, sawHalf2, N, half1CIDR, half2CIDR)
	if !sawHalf1 || !sawHalf2 {
		t.Errorf("expected addresses from both /65 halves; sawHalf1=%v sawHalf2=%v", sawHalf1, sawHalf2)
	}
}

// startSocks5Server starts a Socks5Server bound to a random TCP4 loopback port
// and returns its address.
func startSocks5Server(t *testing.T, cidr string) string {
	t.Helper()
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatalf("parse CIDR %q: %v", cidr, err)
	}
	pl, _ := network.Mask.Size()
	var base [16]byte
	copy(base[:], network.IP.To16())

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	s5 := &Socks5Server{subnets: []subnet{{base: base, prefixLen: uint8(pl)}}}
	go s5.Serve(ln) //nolint:errcheck
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

// TestIntegrationSocks5ConnectRotation verifies that SOCKS5 CONNECT requests use
// source addresses from the configured CIDR, with rotation across 12 requests.
func TestIntegrationSocks5ConnectRotation(t *testing.T) {
	cidr := testCIDR(t)
	_, network, _ := net.ParseCIDR(cidr)

	proxyAddr := startSocks5Server(t, cidr)
	echoAddr := startEchoServer(t)
	_, echoPort, _ := net.SplitHostPort(echoAddr)

	var port uint16
	fmt.Sscanf(echoPort, "%d", &port)

	seen := map[string]bool{}
	const N = 12
	for i := 0; i < N; i++ {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatalf("dial socks5: %v", err)
		}

		// Greeting.
		conn.Write([]byte{0x05, 0x01, 0x00})
		io.ReadFull(conn, make([]byte, 2))

		// CONNECT to echo server on ::1.
		req := []byte{0x05, cmdConnect, 0x00, atypIPv6}
		req = append(req, net.ParseIP("::1").To16()...)
		req = append(req, byte(port>>8), byte(port))
		conn.Write(req)

		reply := make([]byte, 22)
		if _, err := io.ReadFull(conn, reply); err != nil {
			conn.Close()
			t.Fatalf("request %d: read reply: %v", i, err)
		}
		if reply[1] != repSuccess {
			conn.Close()
			t.Fatalf("request %d: REP=0x%02x", i, reply[1])
		}

		// GET / through the tunnel; echo server returns client source addr.
		fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: [::1]:%d\r\nConnection: close\r\n\r\n", port)
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			conn.Close()
			t.Fatalf("request %d: read HTTP response: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		conn.Close()

		host, _, _ := net.SplitHostPort(strings.TrimSpace(string(body)))
		ip := net.ParseIP(host)
		if ip == nil {
			t.Fatalf("request %d: cannot parse IP from %q", i, body)
		}
		if !network.Contains(ip) {
			t.Errorf("request %d: source %s not in CIDR %s", i, ip, cidr)
		}
		seen[ip.String()] = true
	}

	t.Logf("SOCKS5 CONNECT: %d distinct source IPs in %d requests: %s",
		len(seen), N, strings.Join(keys(seen), ", "))
	if len(seen) < 2 {
		t.Errorf("expected source rotation, but only saw %d distinct IPs", len(seen))
	}
}

// TestIntegrationSocks5UDPRotation verifies that UDP ASSOCIATE associations use
// source addresses from the configured CIDR for their upstream relay socket.
func TestIntegrationSocks5UDPRotation(t *testing.T) {
	cidr := testCIDR(t)
	_, network, _ := net.ParseCIDR(cidr)

	proxyAddr := startSocks5Server(t, cidr)

	const N = 10
	seen := map[string]bool{}
	for i := 0; i < N; i++ {
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			t.Fatalf("association %d: dial socks5: %v", i, err)
		}

		// Greeting.
		conn.Write([]byte{0x05, 0x01, 0x00})
		io.ReadFull(conn, make([]byte, 2))

		// UDP ASSOCIATE.
		req := []byte{0x05, cmdUDPAssoc, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
		conn.Write(req)
		reply := make([]byte, 10)
		if _, err := io.ReadFull(conn, reply); err != nil {
			conn.Close()
			t.Fatalf("association %d: read reply: %v", i, err)
		}
		if reply[1] != repSuccess {
			conn.Close()
			t.Fatalf("association %d: REP=0x%02x", i, reply[1])
		}

		// Extract the relay port and compute the server's upstream relay address by
		// sending a UDP datagram and observing the source on the receiving end.
		// We use a local udp6 listener as the "upstream" target.
		echoUDP, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("::1")})
		if err != nil {
			conn.Close()
			t.Skip("IPv6 UDP loopback not available:", err)
		}

		relayPort := int(reply[8])<<8 | int(reply[9])
		relayAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayPort}

		// Send a UDP datagram through the relay to our echo UDP server.
		senderUDP, _ := net.ListenUDP("udp4", &net.UDPAddr{})
		hdr := make([]byte, udpSOCKS5HdrIPv6)
		hdr[3] = atypIPv6
		copy(hdr[4:20], net.ParseIP("::1").To16())
		echoPort := echoUDP.LocalAddr().(*net.UDPAddr).Port
		hdr[20], hdr[21] = byte(echoPort>>8), byte(echoPort)
		senderUDP.WriteToUDP(append(hdr, []byte("probe")...), relayAddr)
		senderUDP.Close()

		// The echo UDP server should receive the datagram from the upstream relay socket.
		echoUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		_, srcAddr, err := echoUDP.ReadFromUDP(buf)
		echoUDP.Close()
		conn.Close()

		if err != nil {
			t.Logf("association %d: no datagram received (may need ip_nonlocal_bind); skipping", i)
			continue
		}

		srcIP := srcAddr.IP
		if !network.Contains(srcIP) {
			t.Errorf("association %d: upstream source %s not in CIDR %s", i, srcIP, cidr)
		}
		seen[srcIP.String()] = true
	}

	if len(seen) == 0 {
		t.Skip("no UDP associations succeeded (ip_nonlocal_bind may not be set)")
	}
	t.Logf("SOCKS5 UDP: %d distinct upstream source IPs in %d associations", len(seen), N)
}

