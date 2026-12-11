package phase2

import "encoding/binary"

// sampleBytes is the number of random bytes per sampling decision.
// Source: one uint64 (encoding/binary) gives a 53-bit-precision float in [0, 1).
const sampleBytes = 8

// bitsPerByte converts byte counts to bit counts.
// Source: definition of a byte (8 bits).
const bitsPerByte = 8

// mantissaBits is the float64 mantissa precision.
// Source: IEEE 754 binary64 (52 stored bits + 1 implicit).
const mantissaBits = 53

func uniform01(b []byte) float64 {
	return float64(binary.BigEndian.Uint64(b)>>(sampleBytes*bitsPerByte-mantissaBits)) / float64(uint64(1)<<mantissaBits)
}
