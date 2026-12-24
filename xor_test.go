package siv

import (
	"bytes"
	"fmt"
	"testing"
)

func TestXORBytes(t *testing.T) {
	// CTR can have any partial block length and may overwrite its input.
	// Authentication XORs a shorter nonce into a full tag in place.
	for n := 0; n <= blockSize; n++ {
		var src, mask, want [blockSize]byte
		for i := range src {
			src[i] = byte(i + 1)
			mask[i] = byte(0xff - i)
			want[i] = src[i]
			if i < n {
				want[i] ^= mask[i]
			}
		}
		dst := src
		xorBytes(dst[:], src[:n], mask[:])
		if dst != want {
			t.Errorf("separate, n=%d: got %x, want %x", n, dst, want)
		}
		dst = src
		xorBytes(dst[:], dst[:n], mask[:])
		if dst != want {
			t.Errorf("in-place, n=%d: got %x, want %x", n, dst, want)
		}
		dst = src
		xorBytes(dst[:], dst[:], mask[:n])
		if dst != want {
			t.Errorf("short mask, n=%d: got %x, want %x", n, dst, want)
		}
	}
}

func TestOpenWipesOutput(t *testing.T) {
	runTests(t, func(t *testing.T) {
		a, err := NewGCM(make([]byte, 16))
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, NonceSize)
		msg := bytes.Repeat([]byte{0xab}, blockSize+1)
		ct := a.Seal(nil, nonce, msg, nil)
		ct[len(ct)-1] ^= 1
		// Leave a guard byte on each side of the appended plaintext.
		buf := bytes.Repeat([]byte{0xff}, len(msg)+2)
		if out, err := a.Open(buf[:1], nonce, ct, nil); err == nil || out != nil {
			t.Fatalf("Open returned (%x, %v), want (nil, error)", out, err)
		}
		if buf[0] != 0xff || buf[len(buf)-1] != 0xff ||
			!bytes.Equal(buf[1:len(buf)-1], make([]byte, len(msg))) {
			t.Fatalf("unexpected buffer after failed Open: %x", buf)
		}
	})
}

func BenchmarkPartialBlock(b *testing.B) {
	for _, n := range []int{1, 15, 1025, 1039} {
		b.Run(fmt.Sprintf("Seal/%d", n), func(b *testing.B) {
			benchmarkSeal(b, NewGCM, 16, make([]byte, n))
		})
		b.Run(fmt.Sprintf("Open/%d", n), func(b *testing.B) {
			benchmarkOpen(b, NewGCM, 16, make([]byte, n))
		})
	}
}
