// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in LICENSE.

// Package argon2 is Argon2id (RFC 9106) in memory its caller owns. It follows
// golang.org/x/crypto/argon2, which allocates that memory on every call, and
// derives the same key from the same arguments: FuzzIDKey holds it to that.
package argon2

import (
	"encoding/binary"
	"math/bits"
	"runtime"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	// Version is the version of Argon2 derived, 1.3
	Version = 0x13

	variant = 2 // Argon2id
	slices  = 4 // of a pass, after each of which the lanes wait for one another
	words   = 128

	// page is the blocks from one lane's scratch to the next: closer, a core's
	// prefetcher takes the lines another is writing, at a sixth of the time
	page = 4
)

// Block is what Argon2 counts its memory in, 1 KiB
type Block [words]uint64

// IDKey derives a key of 1 to 64 bytes in the memory lend gives: the blocks it is
// asked for or more, all zero. They are zero again when IDKey returns: whoever
// reads what was there has the key, or checks a guess at the password for next
// to nothing.
func IDKey(password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32, lend func(n int) []Block) (key []byte) {
	// before the memory is asked for: making it sets a collection off, and one
	// that meets this hash under way keeps copies of what passes through it
	seeds := make([]Block, 2*int(threads))
	apart(func() { seed(seeds, password, salt, time, memory, keyLen) })

	d := newDerivation(time, memory, threads, lend)
	defer d.each(d.wipe)
	d.plant(seeds)
	d.compute()
	apart(func() { key = d.key(keyLen) })
	return key
}

// derivation is one run: the blocks it fills, as lanes of size blocks each, the
// lanes' scratch, and its passes
type derivation struct {
	blocks, scratch     []Block
	passes, lanes, size uint32
}

// newDerivation asks for the cost's memory, of which it fills a multiple of the
// lanes, and a page of scratch for each lane, 16 at least: up to as many, lanes
// do not change the size, and what one derivation leaves the next can use
func newDerivation(time, memory uint32, threads uint8, lend func(n int) []Block) *derivation {
	lanes := uint32(threads)
	unit := slices * lanes
	filled := max(memory/unit*unit, 2*unit)
	n := max(memory, filled) + page*max(lanes, 16)
	blocks := lend(int(n))
	return &derivation{
		blocks: blocks[:filled], scratch: blocks[filled:n],
		passes: time, lanes: lanes, size: filled / lanes,
	}
}

// plant moves the seeds to the lanes they begin
func (d *derivation) plant(seeds []Block) {
	for lane := range d.lanes {
		copy(d.lane(lane), seeds[2*lane:][:2])
	}
	clear(seeds)
	copy(d.scratch, seeds[:2]) // zeros, through the registers the seeds went by
}

// compute fills every block after the seeds, pass by pass
func (d *derivation) compute() {
	for pass := range d.passes {
		for slice := range uint32(slices) {
			d.each(func(lane uint32) { d.segment(pass, slice, lane) })
			if runtime.GOARCH == "wasm" {
				runtime.Gosched() // nothing preempts there: other goroutines run here
			}
		}
	}
}

// apart runs f on a stretch of stack it wipes after, as f's values pass there in
// copies that have no name to clear. It wipes before too: that grows the stack,
// where growing under f would leave the old one behind with a copy. Out of reach
// are a stack a collection moves under f, and registers a signal saves meanwhile.
//
//go:noinline
func apart(f func()) {
	wipeStack()
	defer wipeStack()
	f()
	// the same work on zeros: the registers hold f's last digest until another's,
	// and a signal, as a collection sends them, saves it where nothing wipes it
	first(new(Block), new([blake2b.Size]byte), 0, 0)
}

// wipeStack clears more of the stack below its caller than f reaches
//
//go:noinline
func wipeStack() {
	var below [8 << 10]byte
	clear(below[:])
	runtime.KeepAlive(&below)
}

// each runs f for every lane at once, the last on this goroutine, and waits
func (d *derivation) each(f func(lane uint32)) {
	var wg sync.WaitGroup
	for lane := range d.lanes - 1 {
		wg.Go(func() { f(lane) })
	}
	f(d.lanes - 1)
	wg.Wait()
}

func (d *derivation) lane(lane uint32) []Block {
	return d.blocks[lane*d.size:][:d.size]
}

// wipe zeroes a lane in parts of 256 KiB, with a call between them: one clear of
// it all could not be interrupted, and would hold a collection up for as long.
// Its scratch goes too: G run back from it gives a single pass's last block.
func (d *derivation) wipe(lane uint32) {
	d.scratch[page*lane] = Block{}
	for left := d.lane(lane); len(left) > 0; {
		n := min(len(left), 256)
		wipePart(left[:n])
		left = left[n:]
	}
}

//go:noinline
func wipePart(part []Block) { clear(part) }

// seed fills the first two blocks of every lane from H0
func seed(seeds []Block, password string, salt []byte, time, memory, keyLen uint32) {
	lanes := uint32(len(seeds) / 2)
	h0 := initial(password, salt, time, memory, lanes, keyLen)
	for lane := range lanes {
		first(&seeds[2*lane], &h0, 0, lane)
		first(&seeds[2*lane+1], &h0, 1, lane)
	}
}

// initial is H0, over the cost, the password and the salt. The two zero lengths
// that end its input are the secret and the associated data, which no caller has.
func initial(password string, salt []byte, time, memory, lanes, keyLen uint32) [blake2b.Size]byte {
	var buf [1200]byte
	in := buf[:0]
	for _, v := range [...]uint32{lanes, keyLen, memory, time, Version, variant, uint32(len(password))} {
		in = binary.LittleEndian.AppendUint32(in, v)
	}
	in = binary.LittleEndian.AppendUint32(append(in, password...), uint32(len(salt)))
	return blake2b.Sum512(append(append(in, salt...), make([]byte, 8)...))
}

// first is a lane's first or second block: H0 and the block's place, hashed out
// to 1024 bytes as half of each of 30 digests, each of the one before, and the
// whole of a 31st
func first(b *Block, h0 *[blake2b.Size]byte, column, lane uint32) {
	var in [4 + blake2b.Size + 8]byte
	binary.LittleEndian.PutUint32(in[:], 8*words)
	copy(in[4:], h0[:])
	binary.LittleEndian.PutUint32(in[4+blake2b.Size:], column)
	binary.LittleEndian.PutUint32(in[8+blake2b.Size:], lane)
	digest := blake2b.Sum512(in[:])
	for i := range 31 {
		if i > 0 {
			digest = blake2b.Sum512(digest[:])
		}
		for j := range 4 {
			b[4*i+j] = binary.LittleEndian.Uint64(digest[8*j:])
		}
	}
	for j := range 4 {
		b[words-4+j] = binary.LittleEndian.Uint64(digest[32+8*j:])
	}
}

// segment fills one lane's part of a slice
func (d *derivation) segment(pass, slice, lane uint32) {
	var addresses, zero Block
	work := &d.scratch[page*lane]
	input := Block{uint64(pass), uint64(lane), uint64(slice), uint64(len(d.blocks)), uint64(d.passes), variant}
	// what makes it Argon2id: no reference depends on the data in the first
	// half of the first pass, and every later one does
	independent := pass == 0 && slice < slices/2

	own, size, start := d.lane(lane), d.size/slices, uint32(0)
	if pass == 0 && slice == 0 {
		start = 2 // after the seeds
	}
	for i := start; i < size; i++ {
		at := slice*size + i
		prev := &own[(at+d.size-1)%d.size]
		random := prev[0]
		if independent {
			if i == start || i%words == 0 {
				var once Block
				input[6]++
				addresses = Block{}
				fill(&once, &input, &zero, work)
				fill(&addresses, &once, &zero, work)
			}
			random = addresses[i%words]
		}
		fill(&own[at], prev, d.reference(random, pass, slice, lane, i), work)
	}
}

// reference is the block a random word picks among those filled and not about
// to be: any lane's last three slices, and what its own segment holds so far
func (d *derivation) reference(random uint64, pass, slice, lane, i uint32) *Block {
	from, size := uint32(random>>32)%d.lanes, d.size/slices
	filled, start := (slices-1)*size, (slice+1)%slices*size
	if pass == 0 {
		filled, start = slice*size, 0
		if slice == 0 {
			from = lane
		}
	}
	if from == lane {
		filled += i
	}
	if from == lane || i == 0 {
		filled-- // less the last, which in its own lane is the block before
	}
	x := random & 0xffffffff
	x = x * x >> 32
	x = x * uint64(filled) >> 32
	return &d.lane(from)[(uint64(start)+uint64(filled)-1-x)%uint64(d.size)]
}

// key is the hash of the lanes' last blocks folded into one
func (d *derivation) key(keyLen uint32) []byte {
	last := &d.blocks[len(d.blocks)-1]
	for lane := range d.lanes - 1 {
		block := &d.lane(lane)[d.size-1]
		for i := range last {
			last[i] ^= block[i]
		}
	}
	in := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+8*words), keyLen)
	for _, w := range last {
		in = binary.LittleEndian.AppendUint64(in, w)
	}
	h, _ := blake2b.New(int(keyLen), nil)
	defer h.Reset() // what it holds is one step from the key, as in is
	defer clear(in) // on the heap where the compiler inlines less
	h.Write(in)
	return h.Sum(nil)
}

// fillGo is out ^= G(prev, ref), the compression every block comes from, with t
// to work in: a wiped block takes G's value, a later pass adds to what it held
func fillGo(out, prev, ref, t *Block) {
	for i := range t {
		t[i] = prev[i] ^ ref[i]
		out[i] ^= t[i]
	}
	for i := 0; i < words; i += 16 {
		row((*[16]uint64)(t[i:]))
	}
	for i := 0; i < 16; i += 2 {
		column((*[114]uint64)(t[i:]))
	}
	for i := range t {
		out[i] ^= t[i]
	}
}

// row is a round of BLAKE2b, its G in two halves, over 16 words in a line
func row(v *[16]uint64) {
	v0, v4, v8, v12 := half(v[0], v[4], v[8], v[12], -32, -24)
	v0, v4, v8, v12 = half(v0, v4, v8, v12, -16, -63)
	v1, v5, v9, v13 := half(v[1], v[5], v[9], v[13], -32, -24)
	v1, v5, v9, v13 = half(v1, v5, v9, v13, -16, -63)
	v2, v6, v10, v14 := half(v[2], v[6], v[10], v[14], -32, -24)
	v2, v6, v10, v14 = half(v2, v6, v10, v14, -16, -63)
	v3, v7, v11, v15 := half(v[3], v[7], v[11], v[15], -32, -24)
	v3, v7, v11, v15 = half(v3, v7, v11, v15, -16, -63)
	v0, v5, v10, v15 = half(v0, v5, v10, v15, -32, -24)
	v[0], v[5], v[10], v[15] = half(v0, v5, v10, v15, -16, -63)
	v1, v6, v11, v12 = half(v1, v6, v11, v12, -32, -24)
	v[1], v[6], v[11], v[12] = half(v1, v6, v11, v12, -16, -63)
	v2, v7, v8, v13 = half(v2, v7, v8, v13, -32, -24)
	v[2], v[7], v[8], v[13] = half(v2, v7, v8, v13, -16, -63)
	v3, v4, v9, v14 = half(v3, v4, v9, v14, -32, -24)
	v[3], v[4], v[9], v[14] = half(v3, v4, v9, v14, -16, -63)
}

// column is the same round over two words of each of the block's 8 lines
func column(v *[114]uint64) {
	v0, v4, v8, v12 := half(v[0], v[32], v[64], v[96], -32, -24)
	v0, v4, v8, v12 = half(v0, v4, v8, v12, -16, -63)
	v1, v5, v9, v13 := half(v[1], v[33], v[65], v[97], -32, -24)
	v1, v5, v9, v13 = half(v1, v5, v9, v13, -16, -63)
	v2, v6, v10, v14 := half(v[16], v[48], v[80], v[112], -32, -24)
	v2, v6, v10, v14 = half(v2, v6, v10, v14, -16, -63)
	v3, v7, v11, v15 := half(v[17], v[49], v[81], v[113], -32, -24)
	v3, v7, v11, v15 = half(v3, v7, v11, v15, -16, -63)
	v0, v5, v10, v15 = half(v0, v5, v10, v15, -32, -24)
	v[0], v[33], v[80], v[113] = half(v0, v5, v10, v15, -16, -63)
	v1, v6, v11, v12 = half(v1, v6, v11, v12, -32, -24)
	v[1], v[48], v[81], v[96] = half(v1, v6, v11, v12, -16, -63)
	v2, v7, v8, v13 = half(v2, v7, v8, v13, -32, -24)
	v[16], v[49], v[64], v[97] = half(v2, v7, v8, v13, -16, -63)
	v3, v4, v9, v14 = half(v3, v4, v9, v14, -32, -24)
	v[17], v[32], v[65], v[112] = half(v3, v4, v9, v14, -16, -63)
}

// half of BLAKE2b's G without a message, each sum with twice the product of its
// terms' low halves added. A whole G is past what the compiler inlines.
func half(a, b, c, d uint64, turnD, turnB int) (uint64, uint64, uint64, uint64) {
	a += b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, turnD)
	c += d + 2*uint64(uint32(c))*uint64(uint32(d))
	return a, bits.RotateLeft64(b^c, turnB), c, d
}
