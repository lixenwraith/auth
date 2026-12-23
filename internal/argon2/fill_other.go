//go:build !amd64 || !gc || purego

package argon2

func fill(out, prev, ref, t *Block) { fillGo(out, prev, ref, t) }
