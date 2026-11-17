package verifier

import (
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/precomputes"
)

// Update installs the precomputed inputs published by the trusted GM.
func (verifier *Verifier) Update(auth *PreparedAuthSnarkVerifier) (*PreparedAuthSnarkVerifier, error) {
	prepared := *auth
	if verifier.PreparedVerifyingKey != nil && verifier.PreparedVerifyingKey.RevocationList.KeyName == auth.RevocationList.KeyName {
		prepared.VerifierKey = verifier.PreparedVerifyingKey.VerifierKey
	} else {
		nrKey, err := load.LoadGroupManagerKey(auth.RevocationList.KeyName, "non-revocation")
		if err != nil {
			return nil, err
		}
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(*verifier.VerifyingKey, *nrKey)
		if err != nil {
			return nil, err
		}
		prepared.VerifierKey = vk
	}
	verifier.PreparedVerifyingKey = &prepared
	verifier.Period = auth.Period
	return &prepared, nil
}
