package gm

import (
	"fmt"
	"time"

	"github.com/akakou/zk-ban-system/core/gm/ent/revocation"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
)

type revocationListKey struct {
	before, after, signedThrough int64
}

func (gm *GroupManager[T]) QueryAuthRL(period int64) (*witness.RevocationList, error) {
	previous, err := gm.QueryRL(period-1, period, period)
	if err != nil {
		return nil, err
	}
	current, err := gm.QueryRL(period, period+1, period)
	if err != nil {
		return nil, err
	}
	return &witness.RevocationList{Entries: append(previous.Entries, current.Entries...)}, nil
}

func (gm *GroupManager[T]) QueryUpdateRL(before, now int64) (*witness.RevocationList, error) {
	if before > now {
		return nil, fmt.Errorf("credential period %d is after current period %d", before, now)
	}
	after := now
	if before == now {
		after++
	}
	return gm.QueryRL(before-1, after-1, before)
}

func (gm *GroupManager[T]) QueryRL(before, after, signedThrough int64) (*witness.RevocationList, error) {
	if before >= after {
		return nil, fmt.Errorf("invalid revocation period range: %d to %d", before, after)
	}
	gm.rlMu.Lock()
	defer gm.rlMu.Unlock()

	rows, err := gm.DB.Client.Revocation.Query().
		Where(revocation.And(
			revocation.RevokedPeriodGTE(int(before)),
			revocation.RevokedPeriodLT(int(after)),
			revocation.SignedPeriodLTE(int(signedThrough)),
		)).
		All(*gm.DB.Ctx)
	if err != nil {
		return nil, err
	}
	nyms := make(map[int64][]*primitives.BigInt)
	for _, row := range rows {
		period := int64(row.SignedPeriod)
		nyms[period] = append(nyms[period], primitives.BigIntFromBytes(row.Nym))
	}
	if len(nyms) == 0 {
		nyms[signedThrough] = nil
	}

	index := revocationListKey{
		before:        before,
		after:         after,
		signedThrough: signedThrough,
	}
	// Keep newly signed contexts distinct across GM restarts with the same key.
	gm.rlVersion = max(gm.rlVersion+1, uint64(time.Now().UnixNano()))
	rl, err := gm.GroupSecretKey.GenerateRLFromNyms(gm.revocationLists[index], nyms, gm.rlVersion)
	if err != nil {
		return nil, err
	}
	if gm.revocationLists == nil {
		gm.revocationLists = make(map[revocationListKey]witness.RevocationList)
	}
	gm.revocationLists[index] = rl
	return &rl, nil
}
