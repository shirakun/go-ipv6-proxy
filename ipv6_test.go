package main

import (
	"encoding/hex"
	"net"
	"testing"
)

func TestCombineIPv6BoundaryPrefixes(t *testing.T) {
	base := decodeIPv6Hex(t, "00112233445566778899aabbccddeeff")
	entropy := decodeIPv6Hex(t, "ffeeddccbbaa99887766554433221100")

	tests := []struct {
		name      string
		prefixLen uint8
		want      string
	}{
		{name: "prefix_0", prefixLen: 0, want: "ffeeddccbbaa99887766554433221100"},
		{name: "prefix_1", prefixLen: 1, want: "7feeddccbbaa99887766554433221100"},
		{name: "prefix_7", prefixLen: 7, want: "01eeddccbbaa99887766554433221100"},
		{name: "prefix_8", prefixLen: 8, want: "00eeddccbbaa99887766554433221100"},
		{name: "prefix_9", prefixLen: 9, want: "006eddccbbaa99887766554433221100"},
		{name: "prefix_63", prefixLen: 63, want: "00112233445566767766554433221100"},
		{name: "prefix_64", prefixLen: 64, want: "00112233445566777766554433221100"},
		{name: "prefix_65", prefixLen: 65, want: "0011223344556677f766554433221100"},
		{name: "prefix_127", prefixLen: 127, want: "00112233445566778899aabbccddeefe"},
		{name: "prefix_128", prefixLen: 128, want: "00112233445566778899aabbccddeeff"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := decodeIPv6Hex(t, tt.want)
			got := combineIPv6(base, tt.prefixLen, entropy)
			if got != want {
				t.Fatalf("combineIPv6() = %x, want %x", got, want)
			}
		})
	}
}

// TestCombineIPv6Properties verifies the high-level invariants that the fuzz
// corpus covers partially but are also useful as a deterministic regression test.
func TestCombineIPv6Properties(t *testing.T) {
	base := decodeIPv6Hex(t, "20010db8000000000000000000000000")
	entropy := decodeIPv6Hex(t, "ffeeddccbbaa99887766554433221100")

	for prefix := uint8(0); prefix <= 128; prefix++ {
		result := combineIPv6(base, prefix, entropy)

		// ── Property 1: IPNet.Contains ──────────────────────────────────────
		_, network, _ := net.ParseCIDR("2001:db8::/32")
		if int(prefix) <= 32 {
			// use the actual CIDR that matches the chosen prefix
		} else {
			network = &net.IPNet{
				IP:   net.IP(base[:]),
				Mask: net.CIDRMask(int(prefix), 128),
			}
		}
		_ = network // Contains check uses the mask below

		mask := net.CIDRMask(int(prefix), 128)
		cidr := &net.IPNet{IP: net.IP(base[:]).Mask(mask), Mask: mask}
		if !cidr.Contains(net.IP(result[:])) {
			t.Errorf("prefix=%d: result %x not contained by CIDR %s", prefix, result, cidr)
		}

		// ── Property 2: prefix bits equal base ──────────────────────────────
		var m [16]byte
		copy(m[:], mask)
		for i, byt := range m {
			if result[i]&byt != base[i]&byt {
				t.Errorf("prefix=%d byte[%d]: result&mask=%02x want base&mask=%02x",
					prefix, i, result[i]&byt, base[i]&byt)
			}
		}

		// ── Property 3: host bits equal entropy ─────────────────────────────
		for i := 0; i < 16; i++ {
			hostMask := ^m[i]
			if result[i]&hostMask != entropy[i]&hostMask {
				t.Errorf("prefix=%d byte[%d]: host bits result=%02x want entropy=%02x",
					prefix, i, result[i]&hostMask, entropy[i]&hostMask)
			}
		}
	}
}

// TestCombineIPv6EdgePure checks /0 returns pure entropy and /128 returns pure base.
func TestCombineIPv6EdgePure(t *testing.T) {
	base := decodeIPv6Hex(t, "00112233445566778899aabbccddeeff")
	entropy := decodeIPv6Hex(t, "ffeeddccbbaa99887766554433221100")

	if got := combineIPv6(base, 0, entropy); got != entropy {
		t.Errorf("/0 should equal entropy: got %x", got)
	}
	if got := combineIPv6(base, 128, entropy); got != base {
		t.Errorf("/128 should equal base: got %x", got)
	}
}

// TestRandIPv6AlwaysIPv6 verifies that randIPv6 never returns an IPv4-mapped
// result (Task 2.5): net.IP.To4() must be nil for every generated address.
func TestRandIPv6AlwaysIPv6(t *testing.T) {
	base := decodeIPv6Hex(t, "20010db8000000000000000000000000")

	for _, prefix := range []uint8{0, 1, 32, 63, 64, 65, 127, 128} {
		for i := 0; i < 20; i++ {
			ip, err := randIPv6(base, prefix)
			if err != nil {
				t.Fatalf("prefix=%d: randIPv6 error: %v", prefix, err)
			}
			if ip.To4() != nil {
				t.Errorf("prefix=%d: randIPv6 returned IPv4-mapped address %s", prefix, ip)
			}
			if len(ip) != 16 {
				t.Errorf("prefix=%d: want 16-byte IP, got %d bytes", prefix, len(ip))
			}
		}
	}
}

// FuzzCombineIPv6 verifies all three invariants: prefix bits match base,
// host bits match entropy, and the result is always contained by the CIDR.
func FuzzCombineIPv6(f *testing.F) {
	baseBytes := []byte{0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	entropyBytes := []byte{0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00}
	for _, p := range []uint8{0, 1, 8, 63, 64, 65, 127, 128} {
		f.Add(baseBytes, entropyBytes, p)
	}

	f.Fuzz(func(t *testing.T, rawBase []byte, rawEntropy []byte, rawPrefix uint8) {
		prefix := rawPrefix % 129 // clamp to 0–128

		var base, entropy [16]byte
		copy(base[:], rawBase)
		copy(entropy[:], rawEntropy)

		result := combineIPv6(base, prefix, entropy)

		// Build the network/host masks.
		var netMask [16]byte
		for i := 0; i < int(prefix)/8; i++ {
			netMask[i] = 0xff
		}
		if rem := int(prefix) % 8; rem != 0 {
			netMask[int(prefix)/8] = byte(0xff << (8 - rem))
		}

		// Property 1: network bits of result equal network bits of base.
		for i, m := range netMask {
			if result[i]&m != base[i]&m {
				t.Errorf("prefix=%d byte[%d]: result&mask=%02x want base&mask=%02x",
					prefix, i, result[i]&m, base[i]&m)
			}
		}

		// Property 2: host bits of result equal host bits of entropy.
		for i, m := range netMask {
			hostMask := ^m
			if result[i]&hostMask != entropy[i]&hostMask {
				t.Errorf("prefix=%d byte[%d]: host bits result=%02x want entropy=%02x",
					prefix, i, result[i]&hostMask, entropy[i]&hostMask)
			}
		}

		// Property 3: IPNet.Contains.
		mask := net.CIDRMask(int(prefix), 128)
		cidr := &net.IPNet{IP: net.IP(base[:]).Mask(mask), Mask: mask}
		if !cidr.Contains(net.IP(result[:])) {
			t.Errorf("prefix=%d: result %x not contained by %s", prefix, result, cidr)
		}

		// Property 4: idempotency — applying combineIPv6 again with entropy=result
		// yields the same result (network bits unchanged, host bits re-applied from
		// the same source).
		second := combineIPv6(base, prefix, result)
		for i, m := range netMask {
			if second[i]&m != base[i]&m {
				t.Errorf("idempotency prefix=%d byte[%d]: second pass changed network bit", prefix, i)
			}
		}
	})
}

func decodeIPv6Hex(t *testing.T, value string) [16]byte {
	t.Helper()

	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode test address %q: %v", value, err)
	}
	if len(decoded) != 16 {
		t.Fatalf("decoded test address %q has %d bytes, want 16", value, len(decoded))
	}

	var address [16]byte
	copy(address[:], decoded)
	return address
}
