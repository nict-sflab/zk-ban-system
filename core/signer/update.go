package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func RequestUpdate(rl, signer []byte, after int64, gpk []byte, cache ...*SyncProofs) ([]byte, error) {
	var rlObj zkbanw.RevocationList
	err := codec.UnmarshalRevocationList(rl, &rlObj)
	if err != nil {
		return nil, err
	}
	prover, err := load.LoadUserBasicKey("update")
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

	syncKey, err := core.LoadSyncKey(gpkObj)
	if err != nil {
		return nil, err
	}
	syncState := &SyncProofs{}
	if len(cache) > 0 && cache[0] != nil {
		syncState = cache[0]
	}
	proofs, err := syncState.syncProofs(signerObj, gpkObj, rlObj)
	if err != nil {
		return nil, err
	}
	coreReq, err := zkban.RequestUpdate(after, signerObj, rlObj, gpkObj, prover, proofs, syncKey)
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
