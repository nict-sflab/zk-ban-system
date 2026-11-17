package gm

import (
	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban/precomputes"
)

func (gm *GroupManager[T]) ReadyUpdateVerifyKey(index corecore.KeyIndex) (*PreparedUpdateSnarkVerifier, error) {
	before := index.Second
	after := index.First

	rl, v, err := gm.QueryRL(before, after)
	if err != nil {
		return nil, err
	}

	vk, err := precomputes.NewUpdateVerificationKeyBLS12381(*v.VerifyKey, *v.NonRevocationVerifyKey)
	if err != nil {
		return nil, err
	}

	prepared, err := vk.PrecomputeVerify(after, before, *rl.List, &gm.GroupPublicKey)
	if err != nil {
		return nil, err
	}

	verifier := PreparedUpdateSnarkVerifier{
		VerifierKey: vk,
		Prepared:    *prepared,
	}

	gm.PreparedSnarkVerifiers[index] = &verifier

	return &verifier, nil
}

func (gm *GroupManager[T]) ReadyUpdateVerifyKeys(periodRange, after int64) error {
	before := after - periodRange

	for i := before; i < after; i++ {
		_, err := gm.ReadyUpdateVerifyKey(corecore.KeyIndex{
			First:  after,
			Second: i,
		})

		if err != nil {
			return err
		}
	}

	return nil
}

// PrecomputesForToday reuses the current period's context unless refresh
// is requested after a revocation. Only revocations made in this period apply.
func (gm *GroupManager[T]) PrecomputesForToday(period int64, refresh bool) (*coreverifier.PreparedAuthSnarkVerifier, error) {
	gm.authMu.Lock()
	defer gm.authMu.Unlock()

	if !refresh && gm.authPrecomputes != nil && gm.authPrecomputes.Period == period {
		return gm.authPrecomputes, nil
	}
	// A failed rebuild must not leave the old revocation context available.
	gm.authPrecomputes = nil

	rl, v, err := gm.QueryRL(period, period+1)
	if err != nil {
		return nil, err
	}
	if gm.authVerifier == nil || gm.authKeyName != v.Name {
		vk, err := precomputes.NewAuthVerificationKeyBLS12381(*gm.AuthVerifyKey, *v.NonRevocationVerifyKey)
		if err != nil {
			return nil, err
		}
		gm.authVerifier = vk
		gm.authKeyName = v.Name
	}
	prepared, err := gm.authVerifier.PrecomputeVerify(period, *rl.List, &gm.GroupPublicKey)
	if err != nil {
		return nil, err
	}
	// The receiving Verifier prepares its own verification key; only the
	// inputs and their context are published by the GM.
	gm.authPrecomputes = &coreverifier.PreparedAuthSnarkVerifier{
		Period:         period,
		RevocationList: *rl,
		Prepared:       *prepared,
	}
	return gm.authPrecomputes, nil
}
