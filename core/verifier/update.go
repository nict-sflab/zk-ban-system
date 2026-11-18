package verifier

import (
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/precomputes"
)

// Update prepares the context published by the trusted GM. LinkG16's prepared
// inputs contain private fields and must be reconstructed by each verifier.
func (verifier *Verifier) Update(auth *PreparedAuthSnarkVerifier) (*PreparedAuthSnarkVerifier, error) {
	if auth == nil || len(auth.RevocationList.Entries) == 0 {
		return nil, fmt.Errorf("missing authentication revocation list")
	}
	vk := verifier.verifierKey
	if vk == nil {
		nrKey, err := core.LoadNonRevocationKey(verifier.GroupPublicKey)
		if err != nil {
			return nil, err
		}
		vk, err = precomputes.NewAuthVerificationKeyBLS12381(*verifier.VerifyingKey, nrKey)
		if err != nil {
			return nil, err
		}
	}
	inputs, err := vk.PrecomputeVerify(auth.Period, auth.RevocationList, verifier.GroupPublicKey)
	if err != nil {
		return nil, err
	}
	prepared := *auth
	prepared.prepared = *inputs
	verifier.verifierKey = vk
	verifier.PreparedVerifyingKey = &prepared
	verifier.Period = auth.Period
	return &prepared, nil
}
