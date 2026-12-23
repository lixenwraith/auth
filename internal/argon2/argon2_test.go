package argon2

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2b"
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

// A run leaves nothing in its process that is the key, one hash from it, or a
// guess at the password checked without the memory. A child derives on a new
// stack, which has to grow, and holds still while its memory is read.
func TestARunLeavesNothingOfItsKey(t *testing.T) {
	const passes, memory, threads, keyLen = 2, 64, 2, 32
	salt := []byte("somesaltsomesalt")
	if password, child := os.LookupEnv("ARGON2_TEST_CHILD"); child {
		done := make(chan struct{})
		go func() {
			defer close(done)
			clear(IDKey(make([]Block, Blocks(memory, threads)), password, salt, passes, memory, threads, keyLen))
			fmt.Println("derived")
			io.Copy(io.Discard, os.Stdin)
		}()
		<-done
		return
	}

	password := rand.Text()
	d := newDerivation(make([]Block, Blocks(memory, threads)), passes, memory, threads)
	h0 := d.h0(password, salt, memory, keyLen)
	d.start(password, salt, memory, keyLen)
	first, _ := binary.Append(nil, binary.LittleEndian, d.blocks[0][:4])
	for pass := range d.passes {
		for slice := range uint32(slices) {
			d.each(func(lane uint32) { d.segment(pass, slice, lane) })
		}
	}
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
	maps, _ := os.ReadFile(fmt.Sprintf("/proc/%d/maps", child.Process.Pid))
	process, err := os.Open(fmt.Sprintf("/proc/%d/mem", child.Process.Pid))
	if err != nil {
		t.Skip(err)
	}
	defer process.Close()
	found := map[string]bool{}
	for line := range strings.Lines(string(maps)) {
		var from, to int64
		var mode string
		if _, err := fmt.Sscanf(line, "%x-%x %s", &from, &to, &mode); err != nil || !strings.HasPrefix(mode, "rw") || to-from > 128<<20 {
			continue // the race detector's own maps are terabytes
		}
		part := make([]byte, to-from)
		n, _ := process.ReadAt(part, from)
		for name, value := range map[string][]byte{
			"password": []byte(password), "key": key, "H0": h0[:], "first block": first, "last hash's input": folded[:32], "last hash's state": state,
		} {
			found[name] = found[name] || bytes.Contains(part[:n], value)
		}
	}
	if !found["password"] {
		t.Fatal("the child's own password is not found: the search is blind")
	}
	delete(found, "password")
	for name, left := range found {
		if left {
			t.Errorf("a run leaves its %s", name)
		}
	}
}
