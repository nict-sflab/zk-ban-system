package gm

import (
	"fmt"
	"time"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm/ent/revocation"
	zkbancore "github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
)

func (gm *GroupManager[T]) QueryRL(before, after int64) (*core.RevocationList, *snark.SizedSnarkVerifier, error) {
	if before >= after {
		return nil, nil, fmt.Errorf("invalid revocation period range: %d to %d", before, after)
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
		return nil, nil, err
	}
	nyms := make(map[int64][]*primitives.BigInt)
	for _, row := range rows {
		period := int64(row.SignedPeriod)
		nyms[period] = append(nyms[period], primitives.BigIntFromBytes(row.Nym))
	}
	if len(nyms) == 0 {
		nyms[before] = nil
	}
	verifier, err := SelectProperVerifier(gm.VerifierKeys, &core.RevocationListSize{len(nyms), zkbancore.MaxSession})
	if err != nil {
		return nil, nil, err
	}

	index := core.KeyIndex{First: after, Second: before}
	// Keep newly signed contexts distinct across GM restarts with the same key.
	gm.rlVersion = max(gm.rlVersion+1, uint64(time.Now().UnixNano()))
	rl, err := gm.GroupSecretKey.GenerateRLFromNyms(gm.revocationLists[index], nyms, gm.rlVersion)
	if err != nil {
		return nil, nil, err
	}
	if gm.revocationLists == nil {
		gm.revocationLists = make(map[core.KeyIndex]witness.RevocationList)
	}
	gm.revocationLists[index] = rl
	return &core.RevocationList{List: &rl, KeyName: verifier.Name}, verifier, nil
}
