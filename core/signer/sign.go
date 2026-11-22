package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/primitives"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func Sign(message []byte, count int64, signer []byte, gpk []byte, rl []byte, cache ...*SyncProofs) ([]byte, error) {
	var rlObj zkbanw.RevocationList
	if err := codec.UnmarshalRevocationList(rl, &rlObj); err != nil {
		return nil, err
	}
	prover, err := load.LoadUserBasicKey("sign")
	if err != nil {
		return nil, err
	}
	signerState, err := LoadState(signer, utils.Period())
	if err != nil {
		return nil, err
	}
	signerObj := signerState.witness()

	groupKey, err := zkbanw.GroupPublicKeyFromBytes(gpk)
	if err != nil {
		return nil, err
	}
	syncKey, err := core.LoadSyncKey(groupKey)
	if err != nil {
		return nil, err
	}
	state := &SyncProofs{}
	if len(cache) > 0 && cache[0] != nil {
		state = cache[0]
	}
	proofs, err := state.syncProofs(signerObj, groupKey, rlObj)
	if err != nil {
		return nil, err
	}

	signature, err := zkban.Sign(
		primitives.BigIntFromBytes(message),
		count,
		signerObj,
		rlObj,
		groupKey,
		prover,
		proofs,
		syncKey,
	)
	if err != nil {
		return nil, err
	}

	signatureObj := &core.Signature{
		Signature: signature,
		Message:   message,
	}

	return codec.Marshal(signatureObj)
}
