package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/primitives"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func RequestUpdate(rl, signer []byte, now int64, gpk []byte, cache ...*SyncState) ([]byte, error) {
	var rlObj zkbanw.RevocationList
	err := codec.Unmarshal(rl, &rlObj)
	if err != nil {
		return nil, err
	}
	prover, err := load.LoadUserKey(core.UpdateKeyName, "update")
	if err != nil {
		return nil, err
	}
	var signerObj zkbanw.Signer
	err = codec.Unmarshal(signer, &signerObj)
	if err != nil {
		return nil, err
	}

	gpkObj, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return nil, err
	}

	nonRevocationKey, err := core.LoadNonRevocationKey(gpkObj)
	if err != nil {
		return nil, err
	}
	var state *SyncState
	if len(cache) > 0 {
		state = cache[0]
	}
	proofs, err := state.nonRevocationProofs(&signerObj, gpkObj, rlObj, nonRevocationKey)
	if err != nil {
		return nil, err
	}
	coreReq, err := zkban.RequestUpdate(now, &signerObj, rlObj, gpkObj, prover, proofs, nonRevocationKey)
	if err != nil {
		return nil, err
	}

	req := core.UpdateRequest{
		Before:        signerObj.Period,
		UpdateRequest: coreReq,
	}

	reqBytes, err := codec.Marshal(req)
	if err != nil {
		return nil, err
	}

	return reqBytes, nil
}

func RequestCheckUpdateIsExist(signer []byte, now int64) ([]byte, error) {
	var signerObj zkbanw.Signer
	err := codec.Unmarshal(signer, &signerObj)
	if err != nil {
		return nil, err
	}

	nextPublicKey, err := signerObj.UserSecretKey.PublicKey(now)
	if err != nil {
		return nil, err
	}

	req := core.UpdateRequest{
		Before: signerObj.Period,
		UpdateRequest: &zkban.UpdateRequest{
			PublicKey: nextPublicKey,
			UpdateTicket: &zkbanw.OneTimeTicket{
				Number: primitives.NewBigInt(0),
			},
		},
	}

	reqBytes, err := codec.Marshal(req)
	if err != nil {
		return nil, err
	}

	return reqBytes, nil
}
