package verifier

import (
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/precomputes"
)

// Update prepares the context published by the trusted GM. LinkG16's prepared
// inputs contain private fields and must be reconstructed by each verifier.
func (verifier *Verifier) Update(auth *PreparedAuthSnarkVerifier) (*PreparedAuthSnarkVerifier, error) {
	if auth == nil || auth.RevocationList.List == nil {
		return nil, fmt.Errorf("missing authentication revocation list")
	}
	prepared := *auth
	if verifier.PreparedVerifyingKey != nil && verifier.PreparedVerifyingKey.RevocationList.KeyName == auth.RevocationList.KeyName {
		prepared.verifierKey = verifier.PreparedVerifyingKey.verifierKey
	} else {
		nrKey, err := core.LoadNonRevocationKey(auth.RevocationList.KeyName, verifier.GroupPublicKey)
		if err != nil {
			return nil, err
		}
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(*verifier.VerifyingKey, nrKey)
		if err != nil {
			return nil, err
		}
		prepared.verifierKey = vk
	}
	inputs, err := prepared.verifierKey.PrecomputeVerify(auth.Period, *auth.RevocationList.List, verifier.GroupPublicKey)
	if err != nil {
		return nil, err
	}
	prepared.prepared = *inputs
	verifier.PreparedVerifyingKey = &prepared
	verifier.Period = auth.Period
	return &prepared, nil
}
