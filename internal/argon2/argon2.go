// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in LICENSE.

// Package argon2 is Argon2id (RFC 9106) in memory its caller owns. It follows
// golang.org/x/crypto/argon2, which allocates that memory on every call, and
// derives the same key from the same arguments: FuzzIDKey holds it to that.
package argon2

import (
	"encoding/binary"
	"math/bits"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	// Version is the version of Argon2 derived, 1.3
	Version = 0x13

	variant = 2 // Argon2id
	slices  = 4 // of a pass, after each of which the lanes wait for one another
	words   = 128
)

// Block is what Argon2 counts its memory in, 1 KiB
type Block [words]uint64

// Blocks is how many blocks a derivation of this cost fills
func Blocks(memory uint32, threads uint8) int {
	unit := slices * uint32(threads)
	return int(max(memory/unit*unit, 2*unit))
}

// derivation is one run: its blocks, as lanes of size blocks each, and its passes
type derivation struct {
	blocks              []Block
	passes, lanes, size uint32
}

// IDKey derives a key of 1 to 64 bytes in blocks, at least Blocks of them and
// all zero. They are zero again when it returns: whoever reads what a run left
// there has the key, or checks a guess at the password for next to nothing.
func IDKey(blocks []Block, password string, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
	blocks = blocks[:Blocks(memory, threads)]
	d := derivation{blocks: blocks, passes: time, lanes: uint32(threads), size: uint32(len(blocks)) / uint32(threads)}
	defer d.each(func(lane uint32) { clear(d.lane(lane)) })

	// H0 covers the cost, the password and the salt. The two zero lengths that
	// end it are the secret and the associated data, which no caller has.
	var buf [1200]byte
	in := buf[:0]
	for _, v := range [...]uint32{d.lanes, keyLen, memory, time, Version, variant, uint32(len(password))} {
		in = binary.LittleEndian.AppendUint32(in, v)
	}
	in = binary.LittleEndian.AppendUint32(append(in, password...), uint32(len(salt)))
	in = append(append(in, salt...), make([]byte, 8)...)
	h0 := blake2b.Sum512(in)
	clear(in)
	for lane := range d.lanes {
		seed(&d.lane(lane)[0], &h0, 0, lane)
		seed(&d.lane(lane)[1], &h0, 1, lane)
	}
	clear(h0[:])

	for pass := range time {
		for slice := range uint32(slices) {
			d.each(func(lane uint32) { d.segment(pass, slice, lane) })
		}
	}
	return d.key(keyLen)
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

// seed is a lane's first or second block: H0 and the block's place, hashed out
// to 1024 bytes as half of each of 30 digests, each of the one before, and the
// whole of a 31st
func seed(b *Block, h0 *[blake2b.Size]byte, column, lane uint32) {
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
	clear(in[:])
	clear(digest[:])
}

// segment fills one lane's part of a slice
func (d *derivation) segment(pass, slice, lane uint32) {
	var addresses, zero, scratch Block
	input := Block{uint64(pass), uint64(lane), uint64(slice), uint64(len(d.blocks)), uint64(d.passes), variant}
	// what makes it Argon2id: no reference depends on the data in the first
	// half of the first pass, and every later one does
	independent := pass == 0 && slice < slices/2

	own, size, first := d.lane(lane), d.size/slices, uint32(0)
	if pass == 0 && slice == 0 {
		first = 2 // after the seeds
	}
	for i := first; i < size; i++ {
		at := slice*size + i
		prev := &own[(at+d.size-1)%d.size]
		random := prev[0]
		if independent {
			if i == first || i%words == 0 {
				var once Block
				input[6]++
				addresses = Block{}
				fill(&once, &input, &zero, &scratch)
				fill(&addresses, &once, &zero, &scratch)
			}
			random = addresses[i%words]
		}
		fill(&own[at], prev, d.reference(random, pass, slice, lane, i), &scratch)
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
		for i, w := range d.lane(lane)[d.size-1] {
			last[i] ^= w
		}
	}
	in := binary.LittleEndian.AppendUint32(make([]byte, 0, 4+8*words), keyLen)
	for _, w := range last {
		in = binary.LittleEndian.AppendUint64(in, w)
	}
	h, _ := blake2b.New(int(keyLen), nil)
	h.Write(in)
	clear(in)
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

// row is a round of BLAKE2b, with mix for its G, over 16 words in a line
func row(v *[16]uint64) {
	v0, v4, v8, v12 := mix(v[0], v[4], v[8], v[12])
	v1, v5, v9, v13 := mix(v[1], v[5], v[9], v[13])
	v2, v6, v10, v14 := mix(v[2], v[6], v[10], v[14])
	v3, v7, v11, v15 := mix(v[3], v[7], v[11], v[15])
	v[0], v[5], v[10], v[15] = mix(v0, v5, v10, v15)
	v[1], v[6], v[11], v[12] = mix(v1, v6, v11, v12)
	v[2], v[7], v[8], v[13] = mix(v2, v7, v8, v13)
	v[3], v[4], v[9], v[14] = mix(v3, v4, v9, v14)
}

// column is the same round over two words of each of the block's 8 lines
func column(v *[114]uint64) {
	v0, v4, v8, v12 := mix(v[0], v[32], v[64], v[96])
	v1, v5, v9, v13 := mix(v[1], v[33], v[65], v[97])
	v2, v6, v10, v14 := mix(v[16], v[48], v[80], v[112])
	v3, v7, v11, v15 := mix(v[17], v[49], v[81], v[113])
	v[0], v[33], v[80], v[113] = mix(v0, v5, v10, v15)
	v[1], v[48], v[81], v[96] = mix(v1, v6, v11, v12)
	v[16], v[49], v[64], v[97] = mix(v2, v7, v8, v13)
	v[17], v[32], v[65], v[112] = mix(v3, v4, v9, v14)
}

// mix is BLAKE2b's G without a message, each sum with twice the product of its
// terms' low halves added
func mix(a, b, c, d uint64) (uint64, uint64, uint64, uint64) {
	a += b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -32)
	c += d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -24)
	a += b + 2*uint64(uint32(a))*uint64(uint32(b))
	d = bits.RotateLeft64(d^a, -16)
	c += d + 2*uint64(uint32(c))*uint64(uint32(d))
	b = bits.RotateLeft64(b^c, -63)
	return a, b, c, d
}
