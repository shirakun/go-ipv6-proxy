package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

const (
	udpMaxPayload    = 65535
	udpIPv4MaxRelay  = 65485 // 65507 IPv4 UDP max - 22 byte SOCKS5 IPv6 header
	udpBufSize       = 22 + udpMaxPayload
	udpSOCKS5HdrIPv6 = 22 // RSV(2) + FRAG(1) + ATYP(1) + IPv6(16) + PORT(2)
)

type udpAssociation struct {
	controlConn   net.Conn
	clientRelay   *net.UDPConn
	upstreamRelay *net.UDPConn

	sourceIP net.IP // selected IPv6 (immutable)
	clientIP net.IP // TCP peer IPv4 (immutable)

	clientAddrMu sync.RWMutex
	clientAddr   *net.UDPAddr // fixed by request port or learned from first datagram

	idleTimeout time.Duration
	activity    chan struct{}

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// newUDPAssociation creates a UDP ASSOCIATE relay.
// It writes the success reply and clears the connection deadline on success.
func newUDPAssociation(conn net.Conn, requestPort uint16, subnets []subnet) (*udpAssociation, error) {
	// Extract TCP peer IPv4.
	tcpPeer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("socks5 udp: control connection is not TCP")
	}
	clientIP := tcpPeer.IP.To4()
	if clientIP == nil {
		return nil, errors.New("socks5 udp: control connection peer is not IPv4")
	}

	// Select a random IPv6 source for upstream.
	src, err := randIPv6FromPool(subnets)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: select source: %w", err)
	}

	// Client-facing relay on IPv4.
	clientRelay, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: listen udp4: %w", err)
	}

	// Upstream relay on IPv6 bound to selected source.
	upstreamRelay, err := net.ListenUDP("udp6", &net.UDPAddr{IP: src, Port: 0})
	if err != nil {
		clientRelay.Close()
		return nil, fmt.Errorf("socks5 udp: listen udp6 src=%s: %w", src, err)
	}

	// Build success reply: BND.ADDR = TCP local IPv4, BND.PORT = clientRelay port.
	tcpLocal, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		clientRelay.Close()
		upstreamRelay.Close()
		return nil, errors.New("socks5 udp: cannot get TCP local addr")
	}
	localIPv4 := tcpLocal.IP.To4()
	if localIPv4 == nil {
		localIPv4 = net.IPv4zero.To4()
	}
	relayPort := clientRelay.LocalAddr().(*net.UDPAddr).Port
	if err := socks5WriteIPv4Reply(conn, repSuccess, net.IP(localIPv4), relayPort); err != nil {
		clientRelay.Close()
		upstreamRelay.Close()
		return nil, err
	}

	// Clear handshake deadline before entering relay.
	conn.SetDeadline(time.Time{}) //nolint:errcheck

	ctx, cancel := context.WithCancel(context.Background())
	a := &udpAssociation{
		controlConn:   conn,
		clientRelay:   clientRelay,
		upstreamRelay: upstreamRelay,
		sourceIP:      src,
		clientIP:      clientIP,
		idleTimeout:   60 * time.Second,
		activity:      make(chan struct{}, 1),
		ctx:           ctx,
		cancel:        cancel,
	}

	// If request specified a nonzero port, fix the client endpoint now.
	if requestPort != 0 {
		a.clientAddr = &net.UDPAddr{IP: clientIP, Port: int(requestPort)}
	}

	return a, nil
}

// run starts the relay goroutines and blocks until the association closes.
func (a *udpAssociation) run() {
	a.wg.Add(4)
	go a.watchTCP()
	go a.relayClientToUpstream()
	go a.relayUpstreamToClient()
	go a.idleTimer()
	a.wg.Wait()
}

// watchTCP drains the TCP control connection; closes the association on EOF.
func (a *udpAssociation) watchTCP() {
	defer a.wg.Done()
	io.Copy(io.Discard, a.controlConn) //nolint:errcheck
	a.close()
}

// relayClientToUpstream reads SOCKS5 UDP datagrams from the client relay and
// forwards them to the upstream IPv6 target.
func (a *udpAssociation) relayClientToUpstream() {
	defer a.wg.Done()
	buf := make([]byte, udpBufSize)
	for {
		n, src, err := a.clientRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !src.IP.Equal(a.clientIP) {
			continue // drop: not from control peer IP
		}

		// Once the client endpoint is locked, also enforce the source port.
		a.clientAddrMu.RLock()
		locked := a.clientAddr
		a.clientAddrMu.RUnlock()
		if locked != nil && src.Port != locked.Port {
			continue // drop: wrong source port
		}
		if n < 4 {
			continue // too short for header
		}
		// RSV must be 0x0000.
		if buf[0] != 0 || buf[1] != 0 {
			continue
		}
		frag := buf[2]
		if frag != 0 {
			continue // drop fragmented datagrams
		}
		atyp := buf[3]

		var dstIP net.IP
		var dstPort uint16
		var payload []byte

		switch atyp {
		case atypIPv4:
			continue // drop IPv4 upstream targets (tcp6-only policy)
		case atypIPv6:
			if n < udpSOCKS5HdrIPv6 {
				continue
			}
			dstIP = net.IP(buf[4:20])
			dstPort = binary.BigEndian.Uint16(buf[20:22])
			payload = buf[22:n]
		case atypDomain:
			if n < 8 {
				continue
			}
			domLen := int(buf[4])
			if domLen == 0 || n < 7+domLen {
				continue
			}
			domain := string(buf[5 : 5+domLen])
			dstPort = binary.BigEndian.Uint16(buf[5+domLen : 7+domLen])
			payload = buf[7+domLen : n]
			ctx, cancel := context.WithTimeout(a.ctx, dialTimeout)
			ip, resolveErr := resolveIPv6(ctx, domain)
			cancel()
			if resolveErr != nil {
				continue // drop unresolvable domains
			}
			dstIP = ip
		default:
			continue
		}

		// Lock or learn client endpoint.
		a.clientAddrMu.Lock()
		if a.clientAddr == nil {
			a.clientAddr = &net.UDPAddr{IP: src.IP, Port: src.Port}
		}
		a.clientAddrMu.Unlock()

		if _, err := a.upstreamRelay.WriteToUDP(payload, &net.UDPAddr{IP: dstIP, Port: int(dstPort)}); err != nil {
			if a.ctx.Err() != nil {
				return // association already closing
			}
			continue // transient send error; do not reset the idle timer
		}
		a.resetActivity()
	}
}

// relayUpstreamToClient reads upstream UDP replies and wraps them in SOCKS5
// UDP headers before forwarding to the client relay socket.
func (a *udpAssociation) relayUpstreamToClient() {
	defer a.wg.Done()
	buf := make([]byte, udpBufSize)
	for {
		// Read into buf[udpSOCKS5HdrIPv6:] so we can prepend the header in-place.
		n, sender, err := a.upstreamRelay.ReadFromUDP(buf[udpSOCKS5HdrIPv6:])
		if err != nil {
			return
		}
		if n > udpIPv4MaxRelay {
			continue // too large to forward over IPv4 UDP
		}

		a.clientAddrMu.RLock()
		clientAddr := a.clientAddr
		a.clientAddrMu.RUnlock()
		if clientAddr == nil {
			continue // client endpoint not yet known
		}

		// Write SOCKS5 UDP header in-place before the payload.
		hdr := buf[:udpSOCKS5HdrIPv6]
		hdr[0] = 0x00 // RSV
		hdr[1] = 0x00
		hdr[2] = 0x00 // FRAG
		hdr[3] = atypIPv6
		ip6 := sender.IP.To16()
		copy(hdr[4:20], ip6)
		binary.BigEndian.PutUint16(hdr[20:22], uint16(sender.Port))

		a.clientRelay.WriteToUDP(buf[:udpSOCKS5HdrIPv6+n], clientAddr) //nolint:errcheck
		a.resetActivity()
	}
}

// idleTimer closes the association after idleTimeout of inactivity.
func (a *udpAssociation) idleTimer() {
	defer a.wg.Done()
	timer := time.NewTimer(a.idleTimeout)
	defer timer.Stop()
	for {
		select {
		case <-a.activity:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(a.idleTimeout)
		case <-timer.C:
			log.Printf("socks5 udp src=%q op=idle-timeout", a.sourceIP)
			a.close()
			return
		case <-a.ctx.Done():
			return
		}
	}
}

// resetActivity signals the idle timer that traffic occurred.
func (a *udpAssociation) resetActivity() {
	select {
	case a.activity <- struct{}{}:
	default:
	}
}

// close shuts down the association (idempotent).
func (a *udpAssociation) close() {
	a.closeOnce.Do(func() {
		a.cancel()
		a.controlConn.Close()
		a.clientRelay.Close()
		a.upstreamRelay.Close()
	})
}
