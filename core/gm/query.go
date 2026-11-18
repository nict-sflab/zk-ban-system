package gm

import (
	"fmt"
	"time"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm/ent/revocation"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
)

func (gm *GroupManager[T]) QueryRL(before, after int64) (*witness.RevocationList, error) {
	if before >= after {
		return nil, fmt.Errorf("invalid revocation period range: %d to %d", before, after)
	}
	gm.rlMu.Lock()
	defer gm.rlMu.Unlock()

	rows, err := gm.DB.Client.Revocation.Query().
		Where(revocation.And(
			revocation.RevokedPeriodGTE(int(before)),
			revocation.RevokedPeriodLT(int(after)),
			revocation.SignedPeriodLTE(int(before)),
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
		nyms[before] = nil
	}
	if len(nyms) > gm.MaxPeriods {
		return nil, fmt.Errorf("RL is too large: %d periods, maximum %d", len(nyms), gm.MaxPeriods)
	}

	index := core.KeyIndex{First: after, Second: before}
	// Keep newly signed contexts distinct across GM restarts with the same key.
	gm.rlVersion = max(gm.rlVersion+1, uint64(time.Now().UnixNano()))
	rl, err := gm.GroupSecretKey.GenerateRLFromNyms(gm.revocationLists[index], nyms, gm.rlVersion)
	if err != nil {
		return nil, err
	}
	if gm.revocationLists == nil {
		gm.revocationLists = make(map[core.KeyIndex]witness.RevocationList)
	}
	gm.revocationLists[index] = rl
	return &rl, nil
}
