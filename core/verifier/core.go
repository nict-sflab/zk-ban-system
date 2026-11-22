package verifier

import (
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

type Verifier struct {
	GroupPublicKey       *zkbanw.GroupPublicKey
	VerifyingKey         *groth16.VerifyingKey
	PreparedVerifyingKey *PreparedAuthSnarkVerifier
	Period               int64
	verifierKeys         []*groth16bls.VerifyingKey
}

type PreparedAuthSnarkVerifier struct {
	Period       int64
	PublicInputs [][]fr.Element
}

func DefaultVerifier(gpk *zkbanw.GroupPublicKey, vk *groth16.VerifyingKey, auth *PreparedAuthSnarkVerifier) (*Verifier, error) {
	verifier := Verifier{GroupPublicKey: gpk, VerifyingKey: vk}
	if _, err := verifier.Update(auth); err != nil {
		return nil, err
	}
	return &verifier, nil
}
