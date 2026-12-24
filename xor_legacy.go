//go:build !go1.20

package siv

// xorBytes mirrors crypto/subtle.XORBytes for Go 1.17–1.19.
// The nonce and the final CTR block can be shorter than a block.
func xorBytes(dst, x, y []byte) {
	if len(y) < len(x) {
		x, y = y, x
	}
	if len(dst) < len(x) {
		panic("siv: short XOR destination")
	}
	for i, b := range x {
		dst[i] = b ^ y[i]
	}
}
