package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func testHandler() *ProxyHandler {
	var base [16]byte
	copy(base[:], net.ParseIP("2001::").To16())
	return &ProxyHandler{subnets: []subnet{{base: base, prefixLen: 64}}}
}

// --- 6.1: malformed CONNECT authority → 400 ---

func TestHandleConnectMalformedAuthority(t *testing.T) {
	h := testHandler()
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT noporthost HTTP/1.1\r\nHost: noporthost\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

// --- Service-name port (non-numeric) must be rejected with 400 ---

func TestHandleConnectServiceNamePort(t *testing.T) {
	h := testHandler()
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer conn.Close()

	// "http" is a valid service name but not a numeric port — must be 400.
	fmt.Fprintf(conn, "CONNECT example.com:http HTTP/1.1\r\nHost: example.com:http\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("service-name port: status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

// --- Out-of-range port must be rejected with 400 ---

func TestHandleConnectOutOfRangePort(t *testing.T) {
	h := testHandler()
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT example.com:99999 HTTP/1.1\r\nHost: example.com:99999\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("out-of-range port: status = %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}

// --- 6.2: malformed forward URL (relative, no scheme) → 400 ---

func TestHandleForwardRelativeURL(t *testing.T) {
	h := testHandler()
	r := httptest.NewRequest(http.MethodGet, "/relative/path", nil)
	w := httptest.NewRecorder()

	h.handleForward(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

func TestHandleForwardMissingHost(t *testing.T) {
	h := testHandler()
	r := httptest.NewRequest(http.MethodGet, "http:///path", nil)
	r.URL.Scheme = "http"
	r.URL.Host = "" // explicitly empty
	w := httptest.NewRecorder()

	h.handleForward(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// --- 6.3: hop-by-hop headers stripped ---

func TestStripHopByHopStandardHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Connection", "keep-alive, X-Custom-Hop")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("X-Custom-Hop", "should-be-removed")
	h.Set("Transfer-Encoding", "chunked")
	h.Set("Proxy-Connection", "close")

	stripHopByHop(h)

	if h.Get("Content-Type") == "" {
		t.Error("Content-Type should be preserved")
	}
	for _, name := range []string{
		"Connection", "Keep-Alive", "X-Custom-Hop",
		"Transfer-Encoding", "Proxy-Connection",
	} {
		if h.Get(name) != "" {
			t.Errorf("header %q should have been stripped", name)
		}
	}
}

func TestStripHopByHopPreservesTrailers(t *testing.T) {
	h := http.Header{}
	h.Set("TE", "trailers, deflate")

	stripHopByHop(h)

	if got := h.Get("TE"); got != "trailers" {
		t.Errorf("TE = %q, want %q", got, "trailers")
	}
}

func TestStripHopByHopRemovesNonTrailerTE(t *testing.T) {
	h := http.Header{}
	h.Set("TE", "deflate, gzip")

	stripHopByHop(h)

	if got := h.Get("TE"); got != "" {
		t.Errorf("TE = %q, want empty", got)
	}
}

// --- 6.4: IPv4-only target → 502 (forced tcp6) ---

func TestHandleForwardIPv4Target(t *testing.T) {
	h := testHandler()

	r := httptest.NewRequest(http.MethodGet, "http://192.0.2.1:80/", nil)
	r.RequestURI = ""
	w := httptest.NewRecorder()

	h.handleForward(w, r)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want %d (tcp6 must reject IPv4 target)", w.Code, http.StatusBadGateway)
	}
}

func TestHandleConnectIPv4Authority(t *testing.T) {
	h := testHandler()
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial test server: %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "CONNECT 192.0.2.1:443 HTTP/1.1\r\nHost: 192.0.2.1:443\r\n\r\n")

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusBadGateway)
	}
}

// --- 6.6: bidirectional tunnel with real TCP loopback ---
//
// Uses actual net.Listener / net.Conn so that CloseWrite is available and the
// half-close semantics can be exercised (net.Pipe connections do not implement
// CloseWrite).

func TestTunnelBidirectional(t *testing.T) {
	// Loopback listener acting as the "upstream" side.
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstreamLn.Close()

	var upstreamConn net.Conn
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		c, err := upstreamLn.Accept()
		if err == nil {
			upstreamConn = c
		}
	}()

	// Loopback listener acting as the "client" side.
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen client: %v", err)
	}
	defer clientLn.Close()

	var clientConn net.Conn
	acceptDone2 := make(chan struct{})
	go func() {
		defer close(acceptDone2)
		c, err := clientLn.Accept()
		if err == nil {
			clientConn = c
		}
	}()

	// Dial both listeners to create full-duplex TCP connections.
	proxyToUpstream, err := net.Dial("tcp", upstreamLn.Addr().String())
	if err != nil {
		t.Fatalf("dial upstream: %v", err)
	}
	defer proxyToUpstream.Close()

	proxyToClient, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatalf("dial client: %v", err)
	}
	defer proxyToClient.Close()

	<-acceptDone
	<-acceptDone2
	defer upstreamConn.Close()
	defer clientConn.Close()

	// Run the tunnel between the two proxy-side connections.
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		tunnel(net.ParseIP("::1"), "test:0", proxyToClient, proxyToUpstream)
	}()

	// client → upstream
	if _, err := fmt.Fprint(clientConn, "hello from client"); err != nil {
		t.Fatalf("write client→upstream: %v", err)
	}
	buf := make([]byte, 17)
	if _, err := io.ReadFull(upstreamConn, buf); err != nil {
		t.Fatalf("read upstream side: %v", err)
	}
	if got := string(buf); got != "hello from client" {
		t.Errorf("upstream received %q, want %q", got, "hello from client")
	}

	// upstream → client
	if _, err := fmt.Fprint(upstreamConn, "hello from server"); err != nil {
		t.Fatalf("write upstream→client: %v", err)
	}
	buf2 := make([]byte, 17)
	if _, err := io.ReadFull(clientConn, buf2); err != nil {
		t.Fatalf("read client side: %v", err)
	}
	if got := string(buf2); got != "hello from server" {
		t.Errorf("client received %q, want %q", got, "hello from server")
	}

	// Half-close: client side closes its write direction.
	if tc, ok := clientConn.(*net.TCPConn); ok {
		if err := tc.CloseWrite(); err != nil {
			t.Fatalf("client CloseWrite: %v", err)
		}
	} else {
		clientConn.Close()
	}

	// Upstream should see EOF on its read path.
	n, err := upstreamConn.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Errorf("upstream: expected EOF after client CloseWrite, got n=%d err=%v", n, err)
	}

	// Reverse direction should still work.
	if _, err := fmt.Fprint(upstreamConn, "final"); err != nil {
		t.Fatalf("write upstream after half-close: %v", err)
	}
	buf3 := make([]byte, 5)
	if _, err := io.ReadFull(clientConn, buf3); err != nil {
		t.Fatalf("read client after half-close: %v", err)
	}
	if string(buf3) != "final" {
		t.Errorf("client got %q, want %q", string(buf3), "final")
	}

	// Full close — tunnel goroutines should drain and return.
	upstreamConn.Close()
	clientConn.Close()
	<-tunnelDone
}

// --- 6.5: CONNECT regression — buffered bytes (TLS ClientHello simulation) ---

func TestHandleConnectBufferedBytesDelivered(t *testing.T) {
	echoLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback not available:", err)
	}
	defer echoLn.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(c, c)
			}(c)
		}
	}()

	var base [16]byte
	copy(base[:], net.ParseIP("::1").To16())
	h := &ProxyHandler{subnets: []subnet{{base: base, prefixLen: 128}}}

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	proxyConn, err := net.Dial("tcp", strings.TrimPrefix(proxySrv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer proxyConn.Close()

	echoAddr := echoLn.Addr().String()
	payload := "CLIENTHELLO"
	connectMsg := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n%s", echoAddr, echoAddr, payload)
	if _, err := fmt.Fprint(proxyConn, connectMsg); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}

	br := bufio.NewReader(proxyConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}

	const ping = "PING"
	if _, err := fmt.Fprint(proxyConn, ping); err != nil {
		t.Fatalf("write PING: %v", err)
	}

	want := payload + ping
	got := make([]byte, len(want))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo (%d bytes): %v", len(want), err)
	}
	if string(got) != want {
		t.Errorf("echo = %q, want %q", got, want)
	}
}

// --- logTarget: verify query and credentials are not leaked ---

func TestLogTargetRedaction(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"http://example.com/path?token=secret&key=abc", "http://example.com"},
		{"https://user:pass@example.com:443/foo", "https://example.com:443"},
		{"http://example.com", "http://example.com"},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tt.raw, err)
		}
		if got := logTarget(u); got != tt.want {
			t.Errorf("logTarget(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
}

func TestLogTargetNil(t *testing.T) {
	if got := logTarget(nil); got != "" {
		t.Errorf("logTarget(nil) = %q, want empty", got)
	}
}
