package sip13

import (
	"math/bits"
	"unsafe"
)

// HalfSum32 returns the 32-bit HalfSipHash-1-3 of b with the key k0, k1.
func HalfSum32(k0, k1 uint32, b []byte) uint32 {
	return HalfSum32Str(k0, k1, unsafe.String(unsafe.SliceData(b), len(b)))
}

func readUint32(b string) uint32 {
	_ = b[3] // bounds check hint to compiler; see golang.org/issue/14808
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

// HalfSum32Str returns the 32-bit HalfSipHash-1-3 of p with the key k0, k1.
func HalfSum32Str(k0, k1 uint32, p string) uint32 {
	var v0, v1, v2, v3 uint32

	v0 = k0
	v1 = k1
	v2 = k0 ^ 0x6c796765
	v3 = k1 ^ 0x74656462
	b := uint32(len(p)) << 24

	for len(p) >= 4 {
		m := readUint32(p)
		v3 ^= m
		v0 += v1
		v2 += v3
		v1 = bits.RotateLeft32(v1, 5)
		v3 = bits.RotateLeft32(v3, 8)
		v1 ^= v0
		v3 ^= v2
		v0 = bits.RotateLeft32(v0, 16)
		v2 += v1
		v0 += v3
		v1 = bits.RotateLeft32(v1, 13)
		v3 = bits.RotateLeft32(v3, 7)
		v1 ^= v2
		v3 ^= v0
		v2 = bits.RotateLeft32(v2, 16)
		v0 ^= m
		p = p[4:]
	}

	for _, c := range []byte(p) {
		b = bits.RotateLeft32(b|uint32(c), 24)
	}
	m := bits.RotateLeft32(b, len(p)*8)

	// last block with finalization
	v3 ^= m
	f := uint32(0xff)
	for i := 0; i < 4; i++ {
		v0 += v1
		v2 += v3
		v1 = bits.RotateLeft32(v1, 5)
		v3 = bits.RotateLeft32(v3, 8)
		v1 ^= v0
		v3 ^= v2
		v0 = bits.RotateLeft32(v0, 16)
		v2 += v1
		v0 += v3
		v1 = bits.RotateLeft32(v1, 13)
		v3 = bits.RotateLeft32(v3, 7)
		v1 ^= v2
		v3 ^= v0
		v2 = bits.RotateLeft32(v2, 16)
		v2 ^= f
		v0 ^= m
		m, f = 0, 0 // clear last block and finalization mixins
	}

	return v1 ^ v3
}
