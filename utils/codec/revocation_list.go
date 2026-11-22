package codec

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
)

const (
	revocationListHeader      = "ZKRL\x01"
	revocationListHeaderSize  = len(revocationListHeader) + 5
	revocationEntryHeaderSize = 20
	revocationNymSize         = 32
	revocationSignatureSize   = 64
)

var errInvalidRevocationList = errors.New("invalid revocation list encoding")

// The header stores the format version, accumulator depth and entry count.
// Each entry stores period/i64, version/u64, count/u32, nyms and signatures.
// Integers are little-endian; nyms are big-endian. Shared nyms are sent once.
func MarshalRevocationList(rl *witness.RevocationList) ([]byte, error) {
	if rl == nil || uint64(len(rl.Entries)) > uint64(^uint32(0)) {
		return nil, errInvalidRevocationList
	}
	size := uint64(revocationListHeaderSize)
	for _, entry := range rl.Entries {
		if entry.Period == nil || !entry.Period.IsInt64() || len(entry.Accumulators) == 0 {
			return nil, errInvalidRevocationList
		}
		last := entry.Accumulators[len(entry.Accumulators)-1]
		if len(last.Nyms) < 2 || len(last.Nyms) > core.AccumulatorGroupSize {
			return nil, errInvalidRevocationList
		}
		count := uint64(len(entry.Accumulators)-1)*uint64(core.AccumulatorGroupSize-1) + uint64(len(last.Nyms))
		if count > uint64(^uint32(0)) {
			return nil, errInvalidRevocationList
		}
		size += revocationEntryHeaderSize + count*revocationNymSize + uint64(len(entry.Accumulators))*revocationSignatureSize
	}
	if size > uint64(^uint(0)>>1) {
		return nil, errInvalidRevocationList
	}
	data := make([]byte, int(size))
	copy(data, revocationListHeader)
	data[len(revocationListHeader)] = core.AccumulatorDepth
	binary.LittleEndian.PutUint32(data[len(revocationListHeader)+1:], uint32(len(rl.Entries)))
	offset := revocationListHeaderSize
	for _, entry := range rl.Entries {
		last := entry.Accumulators[len(entry.Accumulators)-1]
		count := (len(entry.Accumulators)-1)*(core.AccumulatorGroupSize-1) + len(last.Nyms)
		binary.LittleEndian.PutUint64(data[offset:], uint64(entry.Period.Int64()))
		binary.LittleEndian.PutUint64(data[offset+8:], entry.Version)
		binary.LittleEndian.PutUint32(data[offset+16:], uint32(count))
		offset += revocationEntryHeaderSize
		signatureOffset := offset + count*revocationNymSize
		var previous *primitives.BigInt
		for i, accumulator := range entry.Accumulators {
			expected := core.AccumulatorGroupSize
			if i == len(entry.Accumulators)-1 {
				expected = len(last.Nyms)
			}
			if len(accumulator.Signature) != revocationSignatureSize || len(accumulator.Nyms) != expected {
				return nil, errInvalidRevocationList
			}
			nyms := accumulator.Nyms
			if i > 0 {
				if nyms[0] == nil || nyms[0].Cmp(&previous.Int) != 0 {
					return nil, errInvalidRevocationList
				}
				nyms = nyms[1:]
			}
			for _, nym := range nyms {
				if nym == nil || nym.Sign() < 0 || nym.BitLen() > revocationNymSize*8 {
					return nil, errInvalidRevocationList
				}
				nym.FillBytes(data[offset : offset+revocationNymSize])
				offset += revocationNymSize
			}
			previous = accumulator.Nyms[len(accumulator.Nyms)-1]
			copy(data[signatureOffset:], accumulator.Signature)
			signatureOffset += revocationSignatureSize
		}
		offset = signatureOffset
	}
	return data, nil
}

func UnmarshalRevocationList(data []byte, rl *witness.RevocationList) error {
	if rl == nil || len(data) < revocationListHeaderSize || string(data[:len(revocationListHeader)]) != revocationListHeader || data[len(revocationListHeader)] != core.AccumulatorDepth {
		return errInvalidRevocationList
	}
	count := uint64(binary.LittleEndian.Uint32(data[len(revocationListHeader)+1:]))
	data = data[revocationListHeaderSize:]
	if count > uint64(len(data)/(revocationEntryHeaderSize+revocationSignatureSize)) {
		return errInvalidRevocationList
	}
	var entries []witness.RevocationEntry
	if count > 0 {
		entries = make([]witness.RevocationEntry, int(count))
	}
	for i := range entries {
		if len(data) < revocationEntryHeaderSize {
			return errInvalidRevocationList
		}
		period := int64(binary.LittleEndian.Uint64(data))
		version := binary.LittleEndian.Uint64(data[8:])
		nymCount := uint64(binary.LittleEndian.Uint32(data[16:]))
		if nymCount < 2 {
			return errInvalidRevocationList
		}
		groupCount := (nymCount-2)/uint64(core.AccumulatorGroupSize-1) + 1
		size := nymCount*revocationNymSize + groupCount*revocationSignatureSize
		data = data[revocationEntryHeaderSize:]
		if size > uint64(len(data)) {
			return errInvalidRevocationList
		}
		values := make([]primitives.BigInt, int(nymCount))
		nyms := make([]*primitives.BigInt, len(values))
		for j := range values {
			nyms[j] = &values[j]
			nyms[j].SetBytes(data[:revocationNymSize])
			data = data[revocationNymSize:]
		}
		signatures := bytes.Clone(data[:int(groupCount)*revocationSignatureSize])
		data = data[int(groupCount)*revocationSignatureSize:]
		accumulators := make([]witness.Accumulator, int(groupCount))
		for j := range accumulators {
			start := j * (core.AccumulatorGroupSize - 1)
			end := min(start+core.AccumulatorGroupSize, len(nyms))
			signatureStart := j * revocationSignatureSize
			signatureEnd := signatureStart + revocationSignatureSize
			accumulators[j] = witness.Accumulator{
				Nyms:      nyms[start:end:end],
				Signature: signatures[signatureStart:signatureEnd:signatureEnd],
			}
		}
		entries[i] = witness.RevocationEntry{
			Period:       primitives.NewBigInt(period),
			Version:      version,
			Accumulators: accumulators,
		}
	}
	if len(data) != 0 {
		return errInvalidRevocationList
	}
	rl.Entries = entries
	return nil
}
