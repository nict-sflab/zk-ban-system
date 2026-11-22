package codec

import (
	"errors"

	"github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
)

const (
	revocationNymSize       = 32
	revocationSignatureSize = 64
)

type revocationPeriod struct {
	Period     int64
	Version    uint64
	Signatures []byte
	Nyms       []byte
}

var errInvalidRevocationList = errors.New("invalid revocation list encoding")

// Shared boundary nyms are stored once. The byte lists use fixed-width values.
func MarshalRevocationList(rl *witness.RevocationList) ([]byte, error) {
	if rl == nil {
		return nil, errInvalidRevocationList
	}
	periods := make([]revocationPeriod, len(rl.Entries))
	for i, entry := range rl.Entries {
		if entry.Period == nil || !entry.Period.IsInt64() || len(entry.Accumulators) == 0 {
			return nil, errInvalidRevocationList
		}
		last := entry.Accumulators[len(entry.Accumulators)-1]
		if len(last.Nyms) < 2 || len(last.Nyms) > core.AccumulatorGroupSize {
			return nil, errInvalidRevocationList
		}
		nymCount := uint64(len(entry.Accumulators)-1)*uint64(core.AccumulatorGroupSize-1) + uint64(len(last.Nyms))
		maxSize := uint64(^uint(0) >> 1)
		if nymCount > maxSize/revocationNymSize || uint64(len(entry.Accumulators)) > maxSize/revocationSignatureSize {
			return nil, errInvalidRevocationList
		}
		period := revocationPeriod{
			Period:     entry.Period.Int64(),
			Version:    entry.Version,
			Signatures: make([]byte, len(entry.Accumulators)*revocationSignatureSize),
			Nyms:       make([]byte, int(nymCount)*revocationNymSize),
		}
		offset := 0
		var previous *primitives.BigInt
		for j, accumulator := range entry.Accumulators {
			expected := core.AccumulatorGroupSize
			if j == len(entry.Accumulators)-1 {
				expected = len(last.Nyms)
			}
			if len(accumulator.Signature) != revocationSignatureSize || len(accumulator.Nyms) != expected {
				return nil, errInvalidRevocationList
			}
			copy(period.Signatures[j*revocationSignatureSize:], accumulator.Signature)
			nyms := accumulator.Nyms
			if j > 0 {
				if nyms[0] == nil || nyms[0].Cmp(&previous.Int) != 0 {
					return nil, errInvalidRevocationList
				}
				nyms = nyms[1:]
			}
			for _, nym := range nyms {
				if nym == nil || nym.Sign() < 0 || nym.BitLen() > revocationNymSize*8 {
					return nil, errInvalidRevocationList
				}
				nym.FillBytes(period.Nyms[offset : offset+revocationNymSize])
				offset += revocationNymSize
			}
			previous = accumulator.Nyms[len(accumulator.Nyms)-1]
		}
		periods[i] = period
	}
	return Marshal(periods)
}

func UnmarshalRevocationList(data []byte, rl *witness.RevocationList) error {
	if rl == nil {
		return errInvalidRevocationList
	}
	var periods []revocationPeriod
	if err := Unmarshal(data, &periods); err != nil {
		return err
	}
	entries := make([]witness.RevocationEntry, len(periods))
	for i, period := range periods {
		if len(period.Signatures)%revocationSignatureSize != 0 || len(period.Nyms)%revocationNymSize != 0 {
			return errInvalidRevocationList
		}
		groupCount := len(period.Signatures) / revocationSignatureSize
		nymCount := len(period.Nyms) / revocationNymSize
		if nymCount < 2 || groupCount != (nymCount-2)/(core.AccumulatorGroupSize-1)+1 {
			return errInvalidRevocationList
		}
		values := make([]primitives.BigInt, nymCount)
		nyms := make([]*primitives.BigInt, nymCount)
		for j := range values {
			nyms[j] = &values[j]
			nyms[j].SetBytes(period.Nyms[j*revocationNymSize : (j+1)*revocationNymSize])
		}
		accumulators := make([]witness.Accumulator, groupCount)
		for j := range accumulators {
			start := j * (core.AccumulatorGroupSize - 1)
			end := min(start+core.AccumulatorGroupSize, nymCount)
			signatureStart := j * revocationSignatureSize
			signatureEnd := signatureStart + revocationSignatureSize
			accumulators[j] = witness.Accumulator{
				Nyms:      nyms[start:end:end],
				Signature: period.Signatures[signatureStart:signatureEnd:signatureEnd],
			}
		}
		entries[i] = witness.RevocationEntry{
			Period:       primitives.NewBigInt(period.Period),
			Version:      period.Version,
			Accumulators: accumulators,
		}
	}
	rl.Entries = entries
	return nil
}
