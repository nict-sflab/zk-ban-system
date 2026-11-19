package gm

import (
	"slices"

	corecore "github.com/akakou/zk-ban-system/core"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func (gm *GroupManager[T]) ReadyUpdateVerifyKey(index corecore.KeyIndex) (*PreparedUpdateSnarkVerifier, error) {
	gm.updateMu.Lock()
	defer gm.updateMu.Unlock()
	before := index.Second
	now := index.First

	rl, err := gm.QueryUpdateRL(before, now)
	if err != nil {
		return nil, err
	}

	cached := gm.PreparedSnarkVerifiers[index]
	if cached != nil && slices.EqualFunc(cached.RevocationList.Entries, rl.Entries, func(a, b zkbanw.RevocationEntry) bool {
		return a.Version == b.Version && a.Period.Cmp(&b.Period.Int) == 0
	}) {
		return cached, nil
	}

	after := now
	if before == now {
		after++
	}
	prepared, err := gm.UpdateVerifyKey.PrecomputeVerify(after, before, *rl, &gm.GroupPublicKey)
	if err != nil {
		return nil, err
	}

	verifier := PreparedUpdateSnarkVerifier{
		Prepared:       *prepared,
		RevocationList: *rl,
	}

	gm.PreparedSnarkVerifiers[index] = &verifier

	return &verifier, nil
}

func (gm *GroupManager[T]) ReadyUpdateVerifyKeys(periodRange, now int64) error {
	gm.updateMu.Lock()
	gm.PreparedSnarkVerifiers = make(map[corecore.KeyIndex]*PreparedUpdateSnarkVerifier)
	gm.updateMu.Unlock()
	before := now - periodRange

	for i := before; i <= now; i++ {
		_, err := gm.ReadyUpdateVerifyKey(corecore.KeyIndex{
			First:  now,
			Second: i,
		})

		if err != nil {
			return err
		}
	}

	return nil
}

// PrecomputesForToday reuses the current period's context unless refresh
// is requested after a revocation.
func (gm *GroupManager[T]) PrecomputesForToday(period int64, refresh bool) (*coreverifier.PreparedAuthSnarkVerifier, error) {
	gm.authMu.Lock()
	defer gm.authMu.Unlock()

	if !refresh && gm.authPrecomputes != nil && gm.authPrecomputes.Period == period {
		return gm.authPrecomputes, nil
	}
	// A failed rebuild must not leave the old revocation context available.
	gm.authPrecomputes = nil

	rl, err := gm.QueryRL(period-1, period+1, period)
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
