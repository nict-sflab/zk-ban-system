package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func RequestUpdate(rl, signer []byte, after int64, gpk []byte, cache ...*SyncState) ([]byte, error) {
	var rlObj zkbanw.RevocationList
	err := codec.Unmarshal(rl, &rlObj)
	if err != nil {
		return nil, err
	}
	prover, err := load.LoadUserKey(core.UpdateKeyName, "update")
	if err != nil {
		return nil, err
	}
	state, err := LoadState(signer, after-1)
	if err != nil {
		return nil, err
	}
	signerObj := state.witness()

	gpkObj, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return nil, err
	}

	nonRevocationKey, err := core.LoadNonRevocationKey(gpkObj)
	if err != nil {
		return nil, err
	}
	var syncState *SyncState
	if len(cache) > 0 {
		syncState = cache[0]
	}
	proofs, err := syncState.nonRevocationProofs(signerObj, gpkObj, rlObj, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	coreReq, err := zkban.RequestUpdate(after, signerObj, rlObj, gpkObj, prover, proofs, nonRevocationKey)
	if err != nil {
		return nil, err
	}

	req := core.UpdateRequest{
		Before:        signerObj.Period,
		UpdateRequest: coreReq,
	}

	return codec.Marshal(req)
}

func RequestCheckUpdateIsExist(signer []byte, after int64) ([]byte, error) {
	signerObj, err := LoadState(signer, after-1)
	if err != nil {
		return nil, err
	}

	nextPublicKey, err := signerObj.UserSecretKey.PublicKey(after)
	if err != nil {
		return nil, err
	}

	req := core.UpdateRequest{
		Before: signerObj.Period,
		UpdateRequest: &zkban.UpdateRequest{
			PublicKey: nextPublicKey,
		},
	}

	return codec.Marshal(req)
}
