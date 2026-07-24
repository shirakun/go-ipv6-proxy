package main

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"
)

// Upstream budgets are shorter than server WriteTimeout so timed-out requests
// can still emit 504 to the client.
const (
	tlsHandshakeTimeout   = 10 * time.Second
	responseHeaderTimeout = 15 * time.Second
)

func (h *ProxyHandler) handleForward(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Scheme == "" || r.URL.Host == "" {
		http.Error(w, "absolute-form URL required", http.StatusBadRequest)
		return
	}
	target := logTarget(r.URL)

	src, err := randIPv6(h.base, h.prefixLen)
	if err != nil {
		log.Printf("forward src=%q target=%q op=select-source err=%v", "<none>", target, err)
		http.Error(w, "failed to select source address", http.StatusInternalServerError)
		return
	}

	dialer := newSourceDialer(src)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _ string, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp6", addr)
		},
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
	}
	defer tr.CloseIdleConnections()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHop(outReq.Header)
	// Clone copies dedicated fields that hop-by-hop header stripping does not
	// touch; clear them so Transport re-derives framing and does not re-send
	// hop-by-hop metadata to the origin.
	outReq.TransferEncoding = nil
	outReq.Trailer = nil
	outReq.Close = false

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		log.Printf("forward src=%q target=%q op=round-trip err=%v", src, target, err)
		if isTimeoutErr(err) {
			http.Error(w, "upstream request timed out", http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	stripHopByHop(resp.Header)
	for name, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(name, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, resp.Body); err != nil {
		log.Printf("forward src=%q target=%q op=copy-body err=%v", src, target, err)
	}
}

// logTarget returns scheme://host only (no userinfo, path, or query) so logs
// do not leak credentials or session tokens from request URLs.
func logTarget(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
