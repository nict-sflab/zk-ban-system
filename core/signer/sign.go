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

func Sign(message []byte, count int64, signer []byte, gpk []byte, rl []byte, cache ...*SyncState) ([]byte, error) {
	var rlObj zkbanw.RevocationList
	if err := codec.Unmarshal(rl, &rlObj); err != nil {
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
	nonRevocationKey, err := core.LoadNonRevocationKey(groupKey)
	if err != nil {
		return nil, err
	}
	var state *SyncState
	if len(cache) > 0 {
		state = cache[0]
	}
	proofs, err := state.nonRevocationProofs(signerObj, groupKey, rlObj, nonRevocationKey)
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
		nonRevocationKey,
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
