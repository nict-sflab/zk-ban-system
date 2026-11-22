package verifier

import (
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	groth16bls "github.com/consensys/gnark/backend/groth16/bls12-381"
)

func (verifier *Verifier) Update(auth *PreparedAuthSnarkVerifier) (*PreparedAuthSnarkVerifier, error) {
	if auth == nil || len(auth.PublicInputs) < 2 || len(auth.PublicInputs[0]) < 3 {
		return nil, fmt.Errorf("missing authentication precomputes")
	}
	keys := verifier.verifierKeys
	if keys == nil {
		vk, ok := (*verifier.VerifyingKey).(*groth16bls.VerifyingKey)
		if !ok {
			return nil, fmt.Errorf("LinkG16 requires BLS12-381")
		}
		syncKey, err := core.LoadSyncKey(verifier.GroupPublicKey)
		if err != nil {
			return nil, err
		}
		keys = []*groth16bls.VerifyingKey{vk, syncKey.Groth16}
	}
	verifierKeys := make([]*groth16bls.VerifyingKey, len(auth.PublicInputs))
	verifierKeys[0] = keys[0]
	for i := 1; i < len(verifierKeys); i++ {
		verifierKeys[i] = keys[1]
	}
	for i, inputs := range auth.PublicInputs {
		if len(inputs) != len(verifierKeys[i].G1.K)-2 {
			return nil, fmt.Errorf("invalid authentication input count at instance %d", i)
		}
	}
	prepared := *auth
	verifier.verifierKeys = verifierKeys
	verifier.PreparedVerifyingKey = &prepared
	verifier.Period = auth.Period
	return &prepared, nil
}
