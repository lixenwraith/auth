//go:build gc && !purego

package argon2

import (
	"math/rand/v2"
	"testing"
)

// kernels are those this CPU runs, the Go one apart
func kernels() map[string]func(out, prev, ref, t *Block) {
	have := map[string]func(out, prev, ref, t *Block){}
	if hasSSSE3 {
		have["SSSE3"] = fillSSSE3
	}
	if hasAVX2 {
		have["AVX2"] = fillAVX2
	}
	return have
}

// Every kernel is the Go one on any blocks, and stays within them: a password
// hashed on one CPU verifies on another
func TestTheKernelsAgree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	random := func() (b Block) {
		for i := range b {
			b[i] = r.Uint64()
		}
		return b
	}
	for name, kernel := range kernels() {
		for range 5_000 {
			before := [3]Block{random(), random(), random()}
			prev, ref := random(), random()
			out, scratch, want := before, before, before[1]
			fillGo(&want, &prev, &ref, new(Block))
			p, q := prev, ref
			kernel(&out[1], &prev, &ref, &scratch[1])
			if out != [3]Block{before[0], want, before[2]} || prev != p || ref != q || scratch[0] != before[0] || scratch[2] != before[2] {
				t.Fatalf("%s is not fillGo", name)
			}
		}
	}
}

func BenchmarkFill(b *testing.B) {
	all := kernels()
	all["Go"] = fillGo
	for name, kernel := range all {
		b.Run(name, func(b *testing.B) {
			var out, prev, ref, scratch Block
			b.SetBytes(1024)
			for b.Loop() {
				kernel(&out, &prev, &ref, &scratch)
			}
		})
	}
}
