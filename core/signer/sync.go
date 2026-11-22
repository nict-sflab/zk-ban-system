package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	zkbanw "github.com/akakou/zk-ban/witness"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type Version = uint64
type Period = int64

type SyncProofs struct {
	Period
	Proofs map[Period]map[Version]*groth16bls.Proof
}

func Sync(signer, gpk, rl []byte, state *SyncProofs) error {
	var signerObj zkbanw.Signer
	if err := codec.Unmarshal(signer, &signerObj); err != nil {
		return err
	}
	var rlObj zkbanw.RevocationList
	if err := codec.UnmarshalRevocationList(rl, &rlObj); err != nil {
		return err
	}
	groupKey, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return err
	}
	if _, err := core.LoadSyncKey(groupKey); err != nil {
		return err
	}
	if state == nil {
		state = &SyncProofs{}
	}
	_, err = state.syncProofs(&signerObj, groupKey, rlObj)
	return err
}

func (state *SyncProofs) syncProofs(signer *zkbanw.Signer, gpk *zkbanw.GroupPublicKey, rl zkbanw.RevocationList) ([]*groth16bls.Proof, error) {
	proofs := make([]*groth16bls.Proof, len(rl.Entries))
	missing := zkbanw.RevocationList{}
	indices := make([]int, 0, len(rl.Entries))
	for i, entry := range rl.Entries {
		proofs[i] = state.Proofs[entry.Period.Int64()][entry.Version]
		if proofs[i] == nil {
			missing.Entries = append(missing.Entries, entry)
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return proofs, nil
	}

	prover, err := core.LoadSyncProver(gpk)
	if err != nil {
		return nil, err
	}
	generated, err := zkban.SyncProves(signer.UserSecretKey, missing, prover)
	if err != nil {
		return nil, err
	}
	if state.Proofs == nil {
		state.Proofs = make(map[Period]map[Version]*groth16bls.Proof)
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
