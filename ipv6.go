package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
)

type subnet struct {
	base      [16]byte
	prefixLen uint8
}

func combineIPv6(base [16]byte, prefixLen uint8, entropy [16]byte) [16]byte {
	if prefixLen > 128 {
		prefixLen = 128
	}

	out := entropy
	wholeBytes := int(prefixLen / 8)
	remainingBits := prefixLen % 8
	copy(out[:wholeBytes], base[:wholeBytes])

	if remainingBits != 0 {
		mask := byte(0xff << (8 - remainingBits))
		out[wholeBytes] = (base[wholeBytes] & mask) | (entropy[wholeBytes] &^ mask)
	}

	return out
}

func randIPv6(base [16]byte, prefixLen uint8) (net.IP, error) {
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, err
	}

	result := combineIPv6(base, prefixLen, entropy)
	return net.IP(result[:]), nil
}

// randIPv6FromPool picks a subnet uniformly at random and returns a random
// IPv6 address within it.  Index selection uses rejection sampling so each
// subnet has exactly equal probability regardless of pool size.
func randIPv6FromPool(subnets []subnet) (net.IP, error) {
	switch len(subnets) {
	case 0:
		return nil, errors.New("no IPv6 subnets configured")
	case 1:
		return randIPv6(subnets[0].base, subnets[0].prefixLen)
	}

	n := uint64(len(subnets))
	// threshold = 2^64 mod n; values below it are rejected to ensure uniformity.
	threshold := -n % n
	for {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return nil, err
		}
		x := binary.BigEndian.Uint64(buf[:])
		if x < threshold {
			continue
		}
		s := subnets[x%n]
		return randIPv6(s.base, s.prefixLen)
	}
}
