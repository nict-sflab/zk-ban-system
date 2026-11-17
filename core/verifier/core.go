package verifier

import (
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/precomputes"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/backend/groth16"
)

type Verifier struct {
	GroupPublicKey       *zkbanw.GroupPublicKey
	VerifyingKey         *groth16.VerifyingKey
	PreparedVerifyingKey *PreparedAuthSnarkVerifier
	Period               int64
}

type PreparedAuthSnarkVerifier struct {
	Period         int64
	RevocationList core.RevocationList
	verifierKey    *precomputes.PreparedAuthVerifyingKey
	prepared       precomputes.PreparedInputs
}

func DefaultVerifier(gpk *zkbanw.GroupPublicKey, vk *groth16.VerifyingKey, auth *PreparedAuthSnarkVerifier) (*Verifier, error) {
	verifier := Verifier{GroupPublicKey: gpk, VerifyingKey: vk}
	if _, err := verifier.Update(auth); err != nil {
		return nil, err
	}
	return &verifier, nil
}
