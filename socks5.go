package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"syscall"
	"time"
)

// SOCKS5 protocol constants (RFC 1928).
const (
	socks5Version = 0x05

	cmdConnect  = 0x01
	cmdBind     = 0x02
	cmdUDPAssoc = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess         = 0x00
	repServerFailure   = 0x01
	repNetUnreachable  = 0x03
	repHostUnreachable = 0x04
	repConnRefused     = 0x05
	repCmdUnsupported  = 0x07
	repAtypUnsupported = 0x08

	noAuth       = 0x00
	noAcceptable = 0xFF
)

// Socks5Server is a SOCKS5 proxy that shares the IPv6 subnet pool with ProxyHandler.
type Socks5Server struct {
	subnets []subnet
}

// Serve accepts SOCKS5 connections from ln until it is closed.
func (s *Socks5Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

func (s *Socks5Server) handleConn(conn net.Conn) {
	defer conn.Close()

	// Per-connection context: cancelled when handleConn returns, which allows
	// in-progress dials to be unblocked if the client closes early.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 30 s handshake deadline; cleared on success before tunnel or UDP relay.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return
	}

	if err := socks5Greet(conn); err != nil {
		return
	}

	cmd, atyp, addr, port, err := socks5ReadRequest(conn)
	if err != nil {
		return
	}

	switch cmd {
	case cmdConnect:
		s.handleConnect(ctx, conn, atyp, addr, port)
	case cmdUDPAssoc:
		s.handleUDPAssoc(conn, port)
	default:
		socks5WriteReply(conn, repCmdUnsupported, net.IPv6loopback, 0) //nolint:errcheck
	}
}

// socks5Greet handles the greeting exchange.
// Accepts no-auth (0x00) only; closes and returns error otherwise.
func socks5Greet(conn net.Conn) error {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	if hdr[0] != socks5Version {
		return errors.New("socks5: bad version")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}
	for _, m := range methods {
		if m == noAuth {
			_, err := conn.Write([]byte{socks5Version, noAuth})
			return err
		}
	}
	conn.Write([]byte{socks5Version, noAcceptable}) //nolint:errcheck
	return errors.New("socks5: no acceptable auth method")
}

// socks5ReadRequest reads and parses a SOCKS5 request.
// addr is returned as a numeric IPv6/IPv4 string or domain name.
func socks5ReadRequest(conn net.Conn) (cmd, atyp byte, addr string, port uint16, err error) {
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(conn, hdr); err != nil {
		return
	}
	if hdr[0] != socks5Version {
		err = errors.New("socks5: bad version in request")
		return
	}
	if hdr[2] != 0x00 {
		err = errors.New("socks5: nonzero RSV in request")
		return
	}
	cmd, atyp = hdr[1], hdr[3]

	switch atyp {
	case atypIPv4:
		buf := make([]byte, 4+2)
		if _, err = io.ReadFull(conn, buf); err != nil {
			return
		}
		addr = net.IP(buf[:4]).String()
		port = binary.BigEndian.Uint16(buf[4:6])

	case atypIPv6:
		buf := make([]byte, 16+2)
		if _, err = io.ReadFull(conn, buf); err != nil {
			return
		}
		addr = net.IP(buf[:16]).String()
		port = binary.BigEndian.Uint16(buf[16:18])

	case atypDomain:
		lenBuf := make([]byte, 1)
		if _, err = io.ReadFull(conn, lenBuf); err != nil {
			return
		}
		if lenBuf[0] == 0 {
			err = errors.New("socks5: zero-length domain")
			return
		}
		domBuf := make([]byte, int(lenBuf[0])+2)
		if _, err = io.ReadFull(conn, domBuf); err != nil {
			return
		}
		addr = string(domBuf[:lenBuf[0]])
		port = binary.BigEndian.Uint16(domBuf[lenBuf[0]:])

	default:
		socks5WriteReply(conn, repAtypUnsupported, net.IPv6loopback, 0) //nolint:errcheck
		err = errors.New("socks5: unsupported ATYP")
	}
	return
}

// socks5WriteReply sends a SOCKS5 reply using ATYP 0x04 (IPv6).
func socks5WriteReply(conn net.Conn, rep byte, ip net.IP, port int) error {
	ip6 := ip.To16()
	if ip6 == nil {
		ip6 = net.IPv6loopback
	}
	buf := make([]byte, 4+16+2)
	buf[0] = socks5Version
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = atypIPv6
	copy(buf[4:20], ip6)
	binary.BigEndian.PutUint16(buf[20:22], uint16(port))
	_, err := conn.Write(buf)
	return err
}

// socks5WriteIPv4Reply sends a SOCKS5 reply using ATYP 0x01 (IPv4) for UDP ASSOCIATE.
func socks5WriteIPv4Reply(conn net.Conn, rep byte, ip net.IP, port int) error {
	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	buf := make([]byte, 4+4+2)
	buf[0] = socks5Version
	buf[1] = rep
	buf[2] = 0x00
	buf[3] = atypIPv4
	copy(buf[4:8], ip4)
	binary.BigEndian.PutUint16(buf[8:10], uint16(port))
	_, err := conn.Write(buf)
	return err
}

// resolveIPv6 resolves a hostname to its first AAAA address using ctx.
func resolveIPv6(ctx context.Context, host string) (net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if a.IP.To4() == nil && len(a.IP) == net.IPv6len {
			return a.IP, nil
		}
	}
	return nil, errors.New("socks5: no AAAA record for " + host)
}

// dialErr2rep maps a dial error to the appropriate SOCKS5 REP byte.
func dialErr2rep(err error) byte {
	if isTimeoutErr(err) {
		return repHostUnreachable
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		var errno syscall.Errno
		if errors.As(opErr.Err, &errno) {
			switch errno {
			case syscall.ECONNREFUSED:
				return repConnRefused
			case syscall.ENETUNREACH:
				return repNetUnreachable
			case syscall.EHOSTUNREACH:
				return repHostUnreachable
			}
		}
	}
	return repServerFailure
}

// handleConnect implements SOCKS5 CONNECT.
func (s *Socks5Server) handleConnect(ctx context.Context, conn net.Conn, atyp byte, addr string, port uint16) {
	authority := net.JoinHostPort(addr, fmt.Sprintf("%d", port))

	// Reject IPv4 targets (tcp6-only policy).
	if atyp == atypIPv4 {
		socks5WriteReply(conn, repAtypUnsupported, net.IPv6loopback, 0) //nolint:errcheck
		return
	}

	src, err := randIPv6FromPool(s.subnets)
	if err != nil {
		log.Printf("socks5 connect op=select-source err=%v", err)
		socks5WriteReply(conn, repServerFailure, net.IPv6loopback, 0) //nolint:errcheck
		return
	}

	// Resolve domain to first AAAA using the per-connection context.
	if atyp == atypDomain {
		resolveCtx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		ip, resolveErr := resolveIPv6(resolveCtx, addr)
		if resolveErr != nil {
			log.Printf("socks5 connect op=resolve addr=%q err=%v", addr, resolveErr)
			socks5WriteReply(conn, repHostUnreachable, net.IPv6loopback, 0) //nolint:errcheck
			return
		}
		authority = net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
	}

	// Use per-connection context so a departing client unblocks the dial.
	upstream, err := newSourceDialer(src).DialContext(ctx, "tcp6", authority)
	if err != nil {
		log.Printf("socks5 connect src=%q authority=%q op=dial err=%v", src, authority, err)
		socks5WriteReply(conn, dialErr2rep(err), net.IPv6loopback, 0) //nolint:errcheck
		return
	}
	defer upstream.Close()

	// Send success reply with upstream local address.
	laddr := upstream.LocalAddr().(*net.TCPAddr)
	if err := socks5WriteReply(conn, repSuccess, laddr.IP, laddr.Port); err != nil {
		return
	}

	// Clear handshake deadline before entering tunnel.
	conn.SetDeadline(time.Time{}) //nolint:errcheck

	tunnel(src, authority, conn, upstream)
}

// handleUDPAssoc implements SOCKS5 UDP ASSOCIATE.
func (s *Socks5Server) handleUDPAssoc(conn net.Conn, requestPort uint16) {
	assoc, err := newUDPAssociation(conn, requestPort, s.subnets)
	if err != nil {
		log.Printf("socks5 udp op=new-association err=%v", err)
		socks5WriteIPv4Reply(conn, repServerFailure, net.IPv4zero, 0) //nolint:errcheck
		return
	}
	assoc.run()
}
