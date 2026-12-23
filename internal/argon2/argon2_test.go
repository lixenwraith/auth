package argon2

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
)

// Whatever the arguments, the key is the one golang.org/x/crypto/argon2
// derives, the memory lent is all zero again, so a second run in it derives
// the same, and nothing past what was asked for is touched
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
		var blocks []Block
		lend := func(n int) []Block {
			if blocks == nil {
				blocks = append(make([]Block, n), Block{1})
			}
			return blocks
		}
		for run := range 2 {
			if got := IDKey(password, salt, time, memory, threads, keyLen, lend); !bytes.Equal(got, want) {
				t.Fatalf("t=%d m=%d p=%d, run %d: %x, x/crypto derives %x", time, memory, threads, run, got, want)
			}
			for i, block := range blocks {
				if past := i == len(blocks)-1; past && block != (Block{1}) || !past && block != (Block{}) {
					t.Fatalf("t=%d m=%d p=%d: block %d, %d were asked for, starts %x", time, memory, threads, i, len(blocks)-1, block[:2])
				}
			}
		}
	})
}

// The password is hashed, with the salt, before the memory is asked for: making
// it sets a collection off, which would meet the hash and keep copies of it
func TestThePasswordIsHashedBeforeMemoryIsMade(t *testing.T) {
	salt := []byte("somesalt")
	want := argon2.IDKey([]byte("password"), salt, 1, 8, 1, 32)
	got := IDKey("password", salt, 1, 8, 1, 32, func(n int) []Block {
		clear(salt)
		return make([]Block, n)
	})
	if !bytes.Equal(got, want) {
		t.Errorf("%x, x/crypto derives %x: the salt was read after the memory was made", got, want)
	}
}

// A run leaves nothing in its process that is the key, one hash from it, or a
// guess at the password checked without the memory. A child derives on a new
// stack, which has to grow, and holds still while its memory is read.
func TestARunLeavesNothingOfItsKey(t *testing.T) {
	const passes, memory, threads, keyLen = 2, 64, 2, 32
	salt := []byte("somesaltsomesalt")
	lend := func(n int) []Block { return make([]Block, n) }
	if password, child := os.LookupEnv("ARGON2_TEST_CHILD"); child {
		done := make(chan struct{})
		go func() {
			defer close(done)
			clear(IDKey(password, salt, passes, memory, threads, keyLen, lend))
			fmt.Println("derived")
			io.Copy(io.Discard, os.Stdin)
		}()
		<-done
		return
	}

	password := rand.Text()
	h0 := initial(password, salt, passes, memory, threads, keyLen)
	seeds := make([]Block, 2*threads)
	seed(seeds, password, salt, passes, memory, keyLen)
	first, _ := binary.Append(nil, binary.LittleEndian, seeds[0][:4])
	d := newDerivation(passes, memory, threads, lend)
	d.plant(seeds)
	d.compute()
	key := d.key(keyLen)
	folded, _ := binary.Append(nil, binary.LittleEndian, d.blocks[len(d.blocks)-1])
	h, _ := blake2b.New(keyLen, nil)
	h.Write(append(binary.LittleEndian.AppendUint32(nil, keyLen), folded...))
	marshaled, _ := h.(encoding.BinaryMarshaler).MarshalBinary()
	var state []byte
	for i := range 8 { // its words follow "b2b", big endian
		state = binary.LittleEndian.AppendUint64(state, binary.BigEndian.Uint64(marshaled[3+8*i:]))
	}

	child := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
	child.Env = append(os.Environ(), "ARGON2_TEST_CHILD="+password)
	stdin, _ := child.StdinPipe()
	stdout, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Skip(err)
	}
	defer child.Wait()
	defer stdin.Close()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); line != "derived\n" {
		t.Fatalf("the child says %q, %v", line, err)
	}
	found := inMemory(t, child.Process.Pid, map[string][]byte{
		"password": []byte(password), "key": key, "H0": h0[:], "first block": first,
		"last hash's input": folded[:32], "last hash's state": state,
	})
	if !found["password"] {
		t.Fatal("the child's own password is not found: the search is blind")
	}
	delete(found, "password")
	for name := range found {
		t.Errorf("a run leaves its %s", name)
	}
}

// No step leaves a word of the seeds in the vector registers: the next signal, as
// a collection sends them, would save it where nothing wipes it. A function of 15
// floats called as one of none reads them: it is given what they held.
func TestAStepLeavesNothingInTheRegisters(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("floats may be passed on the stack")
	}
	var floats func(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o float64)
	var held []uint64
	reflect.ValueOf(&floats).Elem().Set(reflect.MakeFunc(reflect.TypeOf(floats), func(registers []reflect.Value) []reflect.Value {
		held = held[:0]
		for _, register := range registers {
			held = append(held, math.Float64bits(register.Float()))
		}
		return nil
	}))
	read := *(*func())(unsafe.Pointer(&floats))

	seeds, secret := make([]Block, 2), map[uint64]bool{}
	start := func() { seed(seeds, "password", []byte("somesalt"), 1, 8, 32) }
	start()
	for _, block := range seeds {
		for _, word := range block {
			secret[word] = true
		}
	}
	left := func() (n int) {
		for _, word := range held {
			if secret[word] {
				n++
			}
		}
		return n
	}
	d := newDerivation(1, 8, 1, func(n int) []Block { return make([]Block, n) })
	apart(start)
	read()
	hashed := left()
	d.plant(seeds)
	read()
	if planted := left(); hashed > 0 || planted > 0 {
		t.Errorf("%d words after the hash, %d after the seeds are planted", hashed, planted)
	}
	start()
	if read(); left() == 0 {
		t.Skip("none are left here without apart either")
	}
}

// inMemory is which of the values, of 64 bytes at most, the memory of process
// pid holds. The test is skipped where that is not to be read.
func inMemory(t *testing.T, pid int, values map[string][]byte) map[string]bool {
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Skip(err)
	}
	process, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		t.Skip(err)
	}
	defer process.Close()
	found, part := map[string]bool{}, make([]byte, 1<<20)
	for line := range strings.Lines(string(maps)) {
		var from, to int64
		var mode string
		if _, err := fmt.Sscanf(line, "%x-%x %s", &from, &to, &mode); err != nil || !strings.HasPrefix(mode, "rw") || to-from > 128<<20 {
			continue // the race detector's own maps are terabytes
		}
		for ; from < to; from += int64(len(part)) - 64 { // a value across two parts is whole in the second
			n, _ := process.ReadAt(part[:min(int64(len(part)), to-from)], from)
			for name, value := range values {
				if bytes.Contains(part[:n], value) {
					found[name] = true
				}
			}
		}
	}
	return found
}
