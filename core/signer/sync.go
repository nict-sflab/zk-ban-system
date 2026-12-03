package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	zkbanw "github.com/akakou/zk-ban/witness"
)

type SyncState struct {
	Period         int64
	Cache          map[int64]map[uint64]*zkban.SyncProof
	PreviousProofs []*zkban.SyncProof
}

func Sync(signer, gpk []byte, rl zkbanw.RevocationList, state *SyncState) ([]*zkban.SyncProof, error) {
	var signerObj zkbanw.Signer
	if err := codec.Unmarshal(signer, &signerObj); err != nil {
		return nil, err
	}
	groupKey, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return nil, err
	}
	if _, err := core.LoadSyncKey(groupKey); err != nil {
		return nil, err
	}
	if state == nil {
		state = &SyncState{}
	}
	proofs := make([]*zkban.SyncProof, len(rl.Entries))
	missing := zkbanw.RevocationList{}
	indices := make([]int, 0, len(rl.Entries))
	for i, entry := range rl.Entries {
		proofs[i] = state.Cache[entry.Period.Int64()][entry.Version]
		if proofs[i] == nil {
			missing.Entries = append(missing.Entries, entry)
			indices = append(indices, i)
		}
	}
	if len(indices) == 0 {
		return proofs, nil
	}

	prover, err := core.LoadSyncProver(groupKey)
	if err != nil {
		return nil, err
	}
	generated, err := zkban.SyncProves(signerObj.UserSecretKey, missing, prover)
	if err != nil {
		return nil, err
	}
	if state.Cache == nil {
		state.Cache = make(map[int64]map[uint64]*zkban.SyncProof)
	}
	for i, index := range indices {
		entry := rl.Entries[index]
		period := entry.Period.Int64()
		if state.Cache[period] == nil {
			state.Cache[period] = make(map[uint64]*zkban.SyncProof)
		}
		state.Cache[period][entry.Version] = generated[i]
		proofs[index] = generated[i]
	}
	return proofs, nil
}
