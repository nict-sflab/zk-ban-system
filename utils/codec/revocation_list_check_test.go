package codec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand/v2"
	"testing"

	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
	"github.com/stretchr/testify/require"
)

func revocationCheckFixture(t testing.TB, n int) witness.RevocationList {
	t.Helper()
	gsk, _, err := witness.RandomGroupKeyPair()
	require.NoError(t, err)
	nyms := make([]*primitives.BigInt, n)
	for i := range nyms {
		nyms[i] = primitives.RandBigInt()
	}
	rl, err := gsk.GenerateRLFromNyms(witness.RevocationList{}, map[int64][]*primitives.BigInt{207000000: nyms}, ^uint64(0))
	require.NoError(t, err)
	return rl
}

func TestRevocationListCheck(t *testing.T) {
	checkEqual := func(expected, actual witness.RevocationList) {
		t.Helper()
		left, err := Marshal(&expected)
		require.NoError(t, err)
		right, err := Marshal(&actual)
		require.NoError(t, err)
		require.Equal(t, left, right)
	}
	for _, n := range []int{0, 1, 5, 6, 7, 8, 12, 13, 14, 15, 100, 1000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			original := revocationCheckFixture(t, n)
			wire, err := MarshalRevocationList(&original)
			require.NoError(t, err)
			require.Len(t, wire, revocationListHeaderSize+revocationEntryHeaderSize+32*(n+2)+64*(n/7+1))
			var decoded witness.RevocationList
			require.NoError(t, UnmarshalRevocationList(wire, &decoded))
			checkEqual(original, decoded)
			for j := range wire {
				wire[j] = 0
			}
			checkEqual(original, decoded)
		})
	}
	var empty, decoded witness.RevocationList
	wire, err := MarshalRevocationList(&empty)
	require.NoError(t, err)
	require.NoError(t, UnmarshalRevocationList(wire, &decoded))
	require.Empty(t, decoded.Entries)

	multiple := revocationCheckFixture(t, 7)
	other := revocationCheckFixture(t, 8)
	other.Entries[0].Period = primitives.NewBigInt(0)
	multiple.Entries = append(multiple.Entries, other.Entries...)
	wire, err = MarshalRevocationList(&multiple)
	require.NoError(t, err)
	require.NoError(t, UnmarshalRevocationList(wire, &decoded))
	checkEqual(multiple, decoded)
	for end := 0; end < len(wire); end++ {
		require.Error(t, UnmarshalRevocationList(wire[:end], &decoded))
	}
	require.Error(t, UnmarshalRevocationList(append(bytes.Clone(wire), 0), &decoded))
	for _, offset := range []int{0, 4, 5, 6, revocationListHeaderSize + 16} {
		bad := bytes.Clone(wire)
		bad[offset] ^= 0xff
		require.Error(t, UnmarshalRevocationList(bad, &decoded))
	}
	for _, n := range []uint32{0, 1, ^uint32(0)} {
		bad := bytes.Clone(wire)
		binary.LittleEndian.PutUint32(bad[revocationListHeaderSize+16:], n)
		require.Error(t, UnmarshalRevocationList(bad, &decoded))
	}
	gobWire, err := Marshal(&multiple)
	require.NoError(t, err)
	require.Error(t, UnmarshalRevocationList(gobWire, &decoded))
	for i := range 2000 {
		bad := bytes.Clone(wire)
		for range i%16 + 1 {
			bad[rand.IntN(len(bad))] = byte(rand.Uint32())
		}
		_ = UnmarshalRevocationList(bad, &decoded)
	}
	for i, mutate := range []func(*witness.RevocationList){
		func(rl *witness.RevocationList) { rl.Entries[0].Period = nil },
		func(rl *witness.RevocationList) { rl.Entries[0].Accumulators = nil },
		func(rl *witness.RevocationList) { rl.Entries[0].Accumulators[0].Signature = nil },
		func(rl *witness.RevocationList) { rl.Entries[0].Accumulators[0].Nyms = nil },
		func(rl *witness.RevocationList) { rl.Entries[0].Accumulators[0].Nyms[0] = nil },
		func(rl *witness.RevocationList) { rl.Entries[0].Accumulators[0].Nyms[0] = primitives.NewBigInt(-1) },
		func(rl *witness.RevocationList) {
			rl.Entries[0].Accumulators[0].Nyms[0] = &primitives.BigInt{Int: *new(big.Int).Lsh(big.NewInt(1), 256)}
		},
		func(rl *witness.RevocationList) {
			accumulator := &rl.Entries[0].Accumulators[1]
			accumulator.Nyms = append([]*primitives.BigInt(nil), accumulator.Nyms...)
			accumulator.Nyms[0] = primitives.NewBigInt(1)
		},
	} {
		bad := revocationCheckFixture(t, 7)
		mutate(&bad)
		_, err := MarshalRevocationList(&bad)
		require.Error(t, err, "case %d", i)
	}
}

func BenchmarkRevocationListCheck(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		rl := revocationCheckFixture(b, n)
		gobWire, err := Marshal(&rl)
		require.NoError(b, err)
		wire, err := MarshalRevocationList(&rl)
		require.NoError(b, err)
		b.Logf("N=%d gob=%d binary=%d", n, len(gobWire), len(wire))
		b.Run(fmt.Sprintf("%d/GobDecode", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var decoded witness.RevocationList
				if err := Unmarshal(gobWire, &decoded); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("%d/BinaryDecode", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var decoded witness.RevocationList
				if err := UnmarshalRevocationList(wire, &decoded); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("%d/GobEncode", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Marshal(&rl); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("%d/BinaryEncode", n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := MarshalRevocationList(&rl); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
