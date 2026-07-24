package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testSocks5Server starts a Socks5Server on a random TCP4 port and returns
// its address. The server uses 2001::/64 as the source pool.
func testSocks5Server(t *testing.T) string {
	t.Helper()
	var base [16]byte
	copy(base[:], net.ParseIP("2001::").To16())
	s := &Socks5Server{subnets: []subnet{{base: base, prefixLen: 64}}}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go s.Serve(ln) //nolint:errcheck
	return ln.Addr().String()
}

// socks5Dial connects to a SOCKS5 server and returns a raw TCP connection
// positioned just after a successful no-auth greeting.
func socks5Dial(t *testing.T, serverAddr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", serverAddr)
	if err != nil {
		t.Fatalf("dial socks5 server: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	// Greeting: version 5, one method, no-auth.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read greeting response: %v", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		t.Fatalf("bad greeting response: %x", resp)
	}
	return conn
}

// ── Greeting tests ────────────────────────────────────────────────────────────

func TestSocks5NoAuth(t *testing.T) {
	addr := testSocks5Server(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	conn.Write([]byte{0x05, 0x01, 0x00}) //nolint:errcheck
	resp := make([]byte, 2)
	io.ReadFull(conn, resp) //nolint:errcheck

	if resp[0] != 0x05 || resp[1] != 0x00 {
		t.Errorf("want [05 00], got %x", resp)
	}
}

func TestSocks5NoAcceptableMethods(t *testing.T) {
	addr := testSocks5Server(t)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Offer only GSSAPI (0x01) — no no-auth.
	conn.Write([]byte{0x05, 0x01, 0x01}) //nolint:errcheck
	resp := make([]byte, 2)
	io.ReadFull(conn, resp) //nolint:errcheck

	if resp[0] != 0x05 || resp[1] != 0xFF {
		t.Errorf("want [05 FF], got %x", resp)
	}
	// Connection should be closed by server.
	buf := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	n, _ := conn.Read(buf)
	if n != 0 {
		t.Errorf("expected server to close connection, got %d bytes", n)
	}
}

// ── Command rejection tests ───────────────────────────────────────────────────

func TestSocks5BindRejected(t *testing.T) {
	addr := testSocks5Server(t)
	conn := socks5Dial(t, addr)

	// BIND request with IPv6 ATYP loopback.
	req := []byte{0x05, cmdBind, 0x00, atypIPv6}
	req = append(req, net.IPv6loopback.To16()...)
	req = append(req, 0x00, 0x50) // port 80
	conn.Write(req)                //nolint:errcheck

	resp := make([]byte, 4)
	io.ReadFull(conn, resp) //nolint:errcheck
	if resp[1] != repCmdUnsupported {
		t.Errorf("BIND: want REP=0x07, got 0x%02x", resp[1])
	}
}

func TestSocks5ConnectIPv4Rejected(t *testing.T) {
	addr := testSocks5Server(t)
	conn := socks5Dial(t, addr)

	// CONNECT with IPv4 ATYP.
	req := []byte{0x05, cmdConnect, 0x00, atypIPv4, 127, 0, 0, 1, 0x1F, 0x90}
	conn.Write(req) //nolint:errcheck

	resp := make([]byte, 4)
	io.ReadFull(conn, resp) //nolint:errcheck
	if resp[1] != repAtypUnsupported {
		t.Errorf("IPv4 CONNECT: want REP=0x08, got 0x%02x", resp[1])
	}
}

// ── CONNECT tests ─────────────────────────────────────────────────────────────

func TestSocks5ConnectIPv6(t *testing.T) {
	// Start a tcp6 echo server.
	echoLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available:", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()

	// Use /128 source pool so the proxy binds ::1.
	var base [16]byte
	copy(base[:], net.ParseIP("::1").To16())
	s := &Socks5Server{subnets: []subnet{{base: base, prefixLen: 128}}}

	srvLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	go s.Serve(srvLn) //nolint:errcheck

	conn, err := net.Dial("tcp", srvLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, echoPort, _ := net.SplitHostPort(echoLn.Addr().String())
	var port uint16
	fmt.Sscanf(echoPort, "%d", &port)

	// Greeting.
	conn.Write([]byte{0x05, 0x01, 0x00})       //nolint:errcheck
	io.ReadFull(conn, make([]byte, 2))           //nolint:errcheck

	// CONNECT to echo server.
	req := []byte{0x05, cmdConnect, 0x00, atypIPv6}
	req = append(req, net.ParseIP("::1").To16()...)
	req = append(req, byte(port>>8), byte(port))
	const preamble = "CLIENTHELLO"
	req = append(req, []byte(preamble)...)
	conn.Write(req) //nolint:errcheck

	// Read 22-byte reply.
	reply := make([]byte, 22)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != repSuccess {
		t.Fatalf("CONNECT reply: %x", reply[:4])
	}
	if reply[3] != atypIPv6 {
		t.Errorf("reply ATYP: want 0x04, got 0x%02x", reply[3])
	}

	// Send PING and verify echo reflects both preamble and PING.
	conn.Write([]byte("PING")) //nolint:errcheck
	want := preamble + "PING"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != want {
		t.Errorf("echo = %q, want %q", got, want)
	}
}

// ── UDP ASSOCIATE tests ───────────────────────────────────────────────────────

func TestSocks5UDPAssociate(t *testing.T) {
	// Start a udp6 echo server.
	echoLn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback UDP not available:", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 65535)
		for {
			n, src, err := echoLn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			echoLn.WriteToUDP(buf[:n], src) //nolint:errcheck
		}
	}()

	// Proxy server with ::1/128 so upstream socket binds ::1.
	var base [16]byte
	copy(base[:], net.ParseIP("::1").To16())
	s := &Socks5Server{subnets: []subnet{{base: base, prefixLen: 128}}}

	srvLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()
	go s.Serve(srvLn) //nolint:errcheck

	// SOCKS5 TCP control connection.
	ctrlConn, err := net.Dial("tcp", srvLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlConn.Close()

	// Greeting.
	ctrlConn.Write([]byte{0x05, 0x01, 0x00}) //nolint:errcheck
	io.ReadFull(ctrlConn, make([]byte, 2))    //nolint:errcheck

	// UDP ASSOCIATE with port 0 (endpoint learned from first datagram).
	req := []byte{0x05, cmdUDPAssoc, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
	ctrlConn.Write(req)                     //nolint:errcheck

	// Read reply: expect 10 bytes (IPv4 form).
	reply := make([]byte, 10)
	if _, err := io.ReadFull(ctrlConn, reply); err != nil {
		t.Fatalf("UDP ASSOCIATE reply: %v", err)
	}
	if reply[1] != repSuccess {
		t.Fatalf("UDP ASSOCIATE REP=0x%02x", reply[1])
	}
	if reply[3] != atypIPv4 {
		t.Fatalf("UDP ASSOCIATE ATYP=0x%02x, want 0x01", reply[3])
	}
	relayIP := net.IP(reply[4:8])
	relayPort := int(binary.BigEndian.Uint16(reply[8:10]))
	relayAddr := &net.UDPAddr{IP: relayIP, Port: relayPort}

	// Send UDP datagram through relay to echo server.
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientUDP.Close()

	payload := []byte("hello-udp")
	hdr := make([]byte, udpSOCKS5HdrIPv6)
	hdr[0], hdr[1] = 0, 0 // RSV
	hdr[2] = 0             // FRAG
	hdr[3] = atypIPv6
	copy(hdr[4:20], net.IPv6loopback.To16())
	binary.BigEndian.PutUint16(hdr[20:22], uint16(echoPort))
	clientUDP.WriteToUDP(append(hdr, payload...), relayAddr) //nolint:errcheck

	// Read echoed reply.
	clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, _, err := clientUDP.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read UDP reply: %v", err)
	}
	if n < udpSOCKS5HdrIPv6 {
		t.Fatalf("reply too short: %d bytes", n)
	}
	if buf[3] != atypIPv6 {
		t.Errorf("reply ATYP=0x%02x, want 0x04", buf[3])
	}
	gotPayload := buf[udpSOCKS5HdrIPv6:n]
	if string(gotPayload) != string(payload) {
		t.Errorf("echo payload = %q, want %q", gotPayload, payload)
	}
}

func TestSocks5UDPClientIPFilter(t *testing.T) {
	// This test verifies that client IP filtering is applied.
	// We confirm by checking the filtering logic directly: datagrams from
	// a source IP that doesn't match the stored clientIP are dropped.
	clientRelay, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer clientRelay.Close()

	upstreamRelay, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback UDP not available")
	}
	defer upstreamRelay.Close()

	srv, cli := net.Pipe()
	defer srv.Close()
	defer cli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	a := &udpAssociation{
		controlConn:   srv,
		clientRelay:   clientRelay,
		upstreamRelay: upstreamRelay,
		sourceIP:      net.IPv6loopback,
		clientIP:      net.ParseIP("10.0.0.1").To4(), // filter: only accept 10.0.0.1
		idleTimeout:   2 * time.Second,
		activity:      make(chan struct{}, 1),
		ctx:           ctx,
		cancel:        cancel,
	}
	a.clientAddr = &net.UDPAddr{IP: a.clientIP, Port: 12345}

	// relayClientToUpstream calls a.wg.Done() internally, so match with Add(1).
	a.wg.Add(1)
	go a.relayClientToUpstream()

	// Send a UDP datagram from 127.0.0.1 (not the expected 10.0.0.1) — should be dropped.
	hdr := make([]byte, udpSOCKS5HdrIPv6)
	hdr[3] = atypIPv6
	copy(hdr[4:20], net.IPv6loopback.To16())
	binary.BigEndian.PutUint16(hdr[20:22], uint16(upstreamRelay.LocalAddr().(*net.UDPAddr).Port))
	probe := append(hdr, []byte("should-be-dropped")...)

	// Send from 127.0.0.1 which does NOT match clientIP (10.0.0.1).
	senderConn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer senderConn.Close()
	senderConn.WriteToUDP(probe, clientRelay.LocalAddr().(*net.UDPAddr)) //nolint:errcheck

	// Upstream should NOT receive anything.
	upstreamRelay.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 256)
	n, _, _ := upstreamRelay.ReadFromUDP(buf)
	if n > 0 {
		t.Errorf("filtered datagram reached upstream (%d bytes)", n)
	}

	a.close()
	a.wg.Wait()
}

func TestSocks5UDPTCPClose(t *testing.T) {
	srv, cli := net.Pipe()

	clientRelay, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	upstreamRelay, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		clientRelay.Close()
		t.Skip("IPv6 loopback UDP not available")
	}

	ctx, cancel := context.WithCancel(context.Background())
	a := &udpAssociation{
		controlConn:   srv,
		clientRelay:   clientRelay,
		upstreamRelay: upstreamRelay,
		sourceIP:      net.IPv6loopback,
		clientIP:      net.ParseIP("127.0.0.1").To4(),
		idleTimeout:   30 * time.Second,
		activity:      make(chan struct{}, 1),
		ctx:           ctx,
		cancel:        cancel,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		a.run()
	}()

	cli.Close()

	select {
	case <-done:
		// Verify clientRelay is closed.
		clientRelay.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		_, _, readErr := clientRelay.ReadFromUDP(make([]byte, 1))
		if readErr == nil {
			t.Error("clientRelay still readable after close")
		}
	case <-time.After(2 * time.Second):
		t.Error("association did not shut down within 2 s after TCP close")
	}
}

// ── HTTP proxy regression ─────────────────────────────────────────────────────

func TestHTTPProxyUnaffectedBySocks5(t *testing.T) {
	h := testHandler()
	srv := httptest.NewServer(h)
	defer srv.Close()

	r, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
}
