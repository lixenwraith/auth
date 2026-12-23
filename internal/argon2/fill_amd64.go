//go:build gc && !purego

package argon2

var hasSSSE3, hasAVX2 = features()

// features reports what the CPU has, AVX2 under an OS that keeps its registers.
// It asks the CPU itself: x/sys/cpu would be a third module to import.
func features() (ssse3, avx2 bool)

// fillSSSE3 is fillGo two words at a time
//
//go:noescape
func fillSSSE3(out, prev, ref, t *Block)

// fillAVX2 is fillGo four words at a time
//
//go:noescape
func fillAVX2(out, prev, ref, t *Block)

func fill(out, prev, ref, t *Block) {
	switch {
	case hasAVX2:
		fillAVX2(out, prev, ref, t)
	case hasSSSE3:
		fillSSSE3(out, prev, ref, t)
	default:
		fillGo(out, prev, ref, t)
	}
}
