//go:build go1.20

package siv

import "crypto/subtle"

func xorBytes(dst, x, y []byte) {
	subtle.XORBytes(dst, x, y)
}
