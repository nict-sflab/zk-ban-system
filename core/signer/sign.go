package signer

import (
	zkban "github.com/akakou/zk-ban"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/primitives"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func Sign(message []byte, count int64, signer []byte, gpk []byte, rl []byte) ([]byte, error) {
	var rlObj core.RevocationList
	if err := codec.Unmarshal(rl, &rlObj); err != nil {
		return nil, err
	}
	prover, err := load.LoadUserBasicKey("sign")
	if err != nil {
		return nil, err
	}
	signerObj := zkbanw.Signer{}
	err = codec.Unmarshal(signer, &signerObj)
	if err != nil {
		return nil, err
	}

	_, gpkObj, _ := zkbanw.RandomGroupKeyPair()
	_, err = gpkObj.SetBytes(gpk)
	if err != nil {
		return nil, err
	}
	groupKey := &zkbanw.GroupPublicKey{PublicKey: gpkObj}
	nonRevocationProver, err := core.LoadNonRevocationProver(rlObj.KeyName, groupKey)
	if err != nil {
		return nil, err
	}
	proofs, err := zkban.ProveNonRevocations(signerObj.UserSecretKey, *rlObj.List, nonRevocationProver)
	if err != nil {
		return nil, err
	}

	signature, err := zkban.Sign(
		primitives.BigIntFromBytes(message),
		count,
		&signerObj,
		*rlObj.List,
		groupKey,
		prover,
		proofs,
		nonRevocationProver.VerifyKey,
	)
	if err != nil {
		return nil, err
	}

	signatureObj := &core.Signature{
		Signature: signature,
		Message:   message,
	}

	signatureBuf, err := codec.Marshal(signatureObj)
	if err != nil {
		return nil, err
	}

	return signatureBuf, nil
}
