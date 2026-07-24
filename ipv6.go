package main

import (
	"crypto/rand"
	"net"
)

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
