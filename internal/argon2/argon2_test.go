package argon2

import (
	"bytes"
	"testing"

	"golang.org/x/crypto/argon2"
)

// Whatever the arguments, the key is the one golang.org/x/crypto/argon2
// derives, the memory lent is all zero again, so a second run in it derives
// the same, and nothing past Blocks is touched
func FuzzIDKey(f *testing.F) {
	f.Add("password", []byte("somesalt"), uint32(1), uint32(8), uint8(1), uint32(32))
	f.Add("password", []byte("somesalt"), uint32(2), uint32(64), uint8(2), uint32(24))
	f.Add("password", []byte("somesalt"), uint32(3), uint32(4096), uint8(4), uint32(32))
	f.Add("", []byte{}, uint32(1), uint32(0), uint8(4), uint32(64))           // under the least memory
	f.Add("p", []byte("salt"), uint32(3), uint32(1000), uint8(3), uint32(16)) // no multiple of the lanes
	f.Add("p", bytes.Repeat([]byte("salt"), 400), uint32(4), uint32(130), uint8(16), uint32(1))
	f.Fuzz(func(t *testing.T, password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) {
		time, memory, threads, keyLen = max(1, time%5), memory%4097, max(1, threads%17), max(1, keyLen%65)
		want := argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)
		n := Blocks(memory, threads)
		blocks := make([]Block, n+1)
		blocks[n] = Block{1}
		for run := range 2 {
			if got := IDKey(blocks, password, salt, time, memory, threads, keyLen); !bytes.Equal(got, want) {
				t.Fatalf("t=%d m=%d p=%d, run %d: %x, x/crypto derives %x", time, memory, threads, run, got, want)
			}
			for i := range n {
				if blocks[i] != (Block{}) {
					t.Fatalf("t=%d m=%d p=%d: block %d of %d is not wiped", time, memory, threads, i, n)
				}
			}
		}
		if blocks[n] != (Block{1}) {
			t.Fatalf("t=%d m=%d p=%d: written past %d blocks", time, memory, threads, n)
		}
	})
}
