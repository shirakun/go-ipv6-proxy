package main

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

func (h *ProxyHandler) handleConnect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	if r.URL != nil && r.URL.Host != "" {
		authority = r.URL.Host
	}

	host, port, err := net.SplitHostPort(authority)
	if err != nil || host == "" || port == "" {
		http.Error(w, "malformed CONNECT authority", http.StatusBadRequest)
		return
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		http.Error(w, "malformed CONNECT authority", http.StatusBadRequest)
		return
	}

	src, err := randIPv6(h.base, h.prefixLen)
	if err != nil {
		log.Printf("connect src=%q authority=%q op=select-source err=%v", "<none>", authority, err)
		http.Error(w, "failed to select source address", http.StatusInternalServerError)
		return
	}

	upstream, err := newSourceDialer(src).DialContext(r.Context(), "tcp6", authority)
	if err != nil {
		log.Printf("connect src=%q authority=%q op=dial-upstream err=%v", src, authority, err)
		if isTimeoutErr(err) {
			http.Error(w, "upstream connection timed out", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "upstream connection failed", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		log.Printf("connect src=%q authority=%q op=assert-hijacker err=not supported", src, authority)
		http.Error(w, "connection hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, brw, err := hj.Hijack()
	if err != nil {
		log.Printf("connect src=%q authority=%q op=hijack err=%v", src, authority, err)
		// Hijack failed before taking the connection; ResponseWriter is still usable.
		// Upstream is closed by defer.
		http.Error(w, "failed to hijack client connection", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Server ReadTimeout/WriteTimeout deadlines survive Hijack; clear them so
	// long-lived tunnels are not killed after the request write budget expires.
	if err := clientConn.SetDeadline(time.Time{}); err != nil {
		log.Printf("connect src=%q authority=%q op=clear-deadline err=%v", src, authority, err)
		return
	}

	if _, err := brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		log.Printf("connect src=%q authority=%q op=write-200 err=%v", src, authority, err)
		return
	}
	if err := brw.Flush(); err != nil {
		log.Printf("connect src=%q authority=%q op=flush-200 err=%v", src, authority, err)
		return
	}

	if n := brw.Reader.Buffered(); n > 0 {
		if _, err := io.CopyN(upstream, brw.Reader, int64(n)); err != nil {
			log.Printf("connect src=%q authority=%q op=drain-buffer err=%v", src, authority, err)
			return
		}
	}

	tunnel(src, authority, clientConn, upstream)
}

func tunnel(src net.IP, authority string, client, upstream net.Conn) {
	type closeWriter interface{ CloseWrite() error }

	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst, src_ net.Conn, op string) {
		defer wg.Done()
		if _, err := io.Copy(dst, src_); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("connect src=%q authority=%q op=%s err=%v", src, authority, op, err)
		}
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}

	go copy(upstream, client, "copy-client-to-upstream")
	go copy(client, upstream, "copy-upstream-to-client")
	wg.Wait()
}
