package signer

import (
	"crypto/sha256"
	"fmt"

	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/snark"
	zkbanw "github.com/akakou/zk-ban/witness"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type SyncState struct {
	UserKey [sha256.Size]byte
	Proofs  map[int64]map[uint64]*groth16bls.Proof
}

func Sync(signer, gpk, rl []byte, state *SyncState) error {
	var signerObj zkbanw.Signer
	if err := codec.Unmarshal(signer, &signerObj); err != nil {
		return err
	}
	var rlObj zkbanw.RevocationList
	if err := codec.Unmarshal(rl, &rlObj); err != nil {
		return err
	}
	groupKey, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return err
	}
	key, err := core.LoadNonRevocationKey(groupKey)
	if err != nil {
		return err
	}
	_, err = state.nonRevocationProofs(&signerObj, groupKey, rlObj, key)
	return err
}

func (state *SyncState) nonRevocationProofs(signer *zkbanw.Signer, gpk *zkbanw.GroupPublicKey, rl zkbanw.RevocationList, key *snark.NonRevocationVerifyingKey) ([]*groth16bls.Proof, error) {
	if len(rl.Entries) == 0 || len(rl.Entries) > key.MaxPeriods {
		return nil, fmt.Errorf("invalid non-revocation period count: %d", len(rl.Entries))
	}
	if state == nil {
		state = &SyncState{}
	}
	userKey := sha256.Sum256(signer.UserSecretKey.Number.Bytes())
	if state.UserKey != userKey || state.Proofs == nil {
		*state = SyncState{UserKey: userKey, Proofs: make(map[int64]map[uint64]*groth16bls.Proof)}
	}

	proofs := make([]*groth16bls.Proof, len(rl.Entries))
	missing := zkbanw.RevocationList{}
	indices := make([]int, 0, len(rl.Entries))
	for i, entry := range rl.Entries {
		if entry.Period == nil {
			return nil, fmt.Errorf("missing revocation period")
		}
		proofs[i] = state.Proofs[entry.Period.Int64()][entry.Version]
		if proofs[i] == nil {
			missing.Entries = append(missing.Entries, entry)
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return proofs, nil
	}

	prover, err := core.LoadNonRevocationProver(gpk)
	if err != nil {
		return nil, err
	}
	generated, err := zkban.ProveNonRevocations(signer.UserSecretKey, missing, prover)
	if err != nil {
		return nil, err
	}
	for i, index := range indices {
		entry := rl.Entries[index]
		period := entry.Period.Int64()
		if state.Proofs[period] == nil {
			state.Proofs[period] = make(map[uint64]*groth16bls.Proof)
		}
		state.Proofs[period][entry.Version] = generated[i]
		proofs[index] = generated[i]
	}
	return proofs, nil
}
