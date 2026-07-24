package main

import (
	"net"
	"net/http"
	"strings"
	"time"
)

type ProxyHandler struct {
	base      [16]byte
	prefixLen uint8
}

func (h *ProxyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.handleConnect(w, r)
		return
	}
	h.handleForward(w, r)
}

// Dial budget is kept shorter than http.Server.WriteTimeout so a dial
// timeout still leaves time to write a 502/504 response to the client.
const dialTimeout = 10 * time.Second

func newSourceDialer(ip net.IP) *net.Dialer {
	return &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: ip, Port: 0},
		Timeout:   dialTimeout,
	}
}

func stripHopByHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Connection",
		"Proxy-Authenticate", "Proxy-Authorization",
		"Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(name)
	}
	keepTrailers := false
	for _, v := range h.Values("TE") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "trailers") {
				keepTrailers = true
			}
		}
	}
	h.Del("TE")
	if keepTrailers {
		h.Set("TE", "trailers")
	}
}
