package gm

import (
	"slices"

	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban/precomputes"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func (gm *GroupManager[T]) ReadyUpdateVerifyKey(index corecore.KeyIndex) (*PreparedUpdateSnarkVerifier, error) {
	gm.updateMu.Lock()
	defer gm.updateMu.Unlock()
	before := index.Second
	after := index.First

	rl, v, err := gm.QueryRL(before, after)
	if err != nil {
		return nil, err
	}

	cached := gm.PreparedSnarkVerifiers[index]
	if cached != nil && cached.RevocationList.KeyName == rl.KeyName &&
		slices.EqualFunc(cached.RevocationList.List.Entries, rl.List.Entries, func(a, b zkbanw.RevocationEntry) bool {
			return a.Version == b.Version && a.Period.Cmp(&b.Period.Int) == 0
		}) {
		return cached, nil
	}

	vk, err := precomputes.NewUpdateVerificationKeyBLS12381(*v.VerifyKey, v.NonRevocationKey)
	if err != nil {
		return nil, err
	}

	prepared, err := vk.PrecomputeVerify(after, before, *rl.List, &gm.GroupPublicKey)
	if err != nil {
		return nil, err
	}

	verifier := PreparedUpdateSnarkVerifier{
		VerifierKey:    vk,
		Prepared:       *prepared,
		RevocationList: *rl,
	}

	gm.PreparedSnarkVerifiers[index] = &verifier

	return &verifier, nil
}

func (gm *GroupManager[T]) ReadyUpdateVerifyKeys(periodRange, after int64) error {
	gm.updateMu.Lock()
	gm.PreparedSnarkVerifiers = make(map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier)
	gm.updateMu.Unlock()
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

	rl, _, err := gm.QueryRL(period, period+1)
	if err != nil {
		return nil, err
	}
	// The receiving Verifier reconstructs LinkG16's private prepared inputs.
	gm.authPrecomputes = &coreverifier.PreparedAuthSnarkVerifier{
		Period:         period,
		RevocationList: *rl,
	}
	return gm.authPrecomputes, nil
}
