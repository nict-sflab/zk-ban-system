package signer

import (
	"slices"

	zkban "github.com/akakou/zk-ban"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	periodutils "github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/witness"
)

func Sync(signer, gpk []byte, gmURL, mode string, state *coresigner.SyncState, before ...int64) ([]*zkban.SyncProof, error) {
	if state == nil {
		state = &coresigner.SyncState{}
	}
	period := periodutils.Period()
	if mode == "auth" && (state.Period != period || len(state.PreviousProofs) == 0) {
		if _, err := Sync(signer, gpk, gmURL, "switch", state); err != nil {
			return nil, err
		}
	}
	data, err := FetchRevocationList(gmURL, mode, before...)
	if err != nil {
		return nil, err
	}
	var rl witness.RevocationList
	if err := codec.UnmarshalRevocationList(data, &rl); err != nil {
		return nil, err
	}
	proofs, err := coresigner.Sync(signer, gpk, rl, state)
	if err != nil {
		return nil, err
	}
	if mode == "switch" {
		state.Period = period
		state.PreviousProofs = proofs
	} else if mode == "auth" {
		proofs = slices.Concat(state.PreviousProofs, proofs)
	}
	return proofs, nil
}
