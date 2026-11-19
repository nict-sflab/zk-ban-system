package gm_test

import (
	"testing"

	"github.com/akakou/zk-ban-system/core/gm"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
	"github.com/stretchr/testify/require"
)

func TestQuery(t *testing.T) {
	gsk, gpk, err := witness.RandomGroupKeyPair()
	require.NoError(t, err)
	db, err := gm.NewDB(&gm.DBConfig{Type: "sqlite3", Config: "file:query-test?mode=memory&cache=shared&_fk=1"})
	require.NoError(t, err)
	t.Cleanup(db.Close)
	// Querying signed accumulators does not require SNARK setup.
	g := &gm.GroupManager[string]{
		GroupSecretKey: *gsk, GroupPublicKey: *gpk, DB: db,
		MaxPeriods: 2,
	}
	insert := func(nym int64, revoked, signed int) {
		_, err := db.Client.Revocation.Create().SetNym(primitives.NewBigInt(nym).Bytes()).
			SetRevokedPeriod(revoked).SetSignedPeriod(signed).Save(*db.Ctx)
		require.NoError(t, err)
	}
	insert(30, 3, 0)
	insert(10, 3, 0)
	insert(20, 3, 1)
	insert(10, 3, 0)
	insert(99, 2, 0) // Outside the revocation window.
	insert(98, 4, 0)
	insert(97, 3, 4) // Signed after the credential's period.
	rl, err := g.QueryRL(3, 4, 3)
	require.NoError(t, err)
	require.Len(t, rl.Entries, 2)
	first := rl.Entries[0]
	require.Equal(t, int64(0), first.Period.Int64())
	require.Equal(t, int64(10), first.Accumulators[0].Nyms[1].Int64())
	require.Equal(t, int64(30), first.Accumulators[0].Nyms[2].Int64())
	require.Len(t, first.Accumulators[0].Nyms, 4) // Boundaries plus two unique nyms.
	repeated, err := g.QueryRL(3, 4, 3)
	require.NoError(t, err)
	require.Equal(t, rl, repeated)
	insert(15, 3, 0)
	updated, err := g.QueryRL(3, 4, 3)
	require.NoError(t, err)
	require.Greater(t, updated.Entries[0].Version, first.Version)
	require.Equal(t, rl.Entries[1], updated.Entries[1])
	restarted := &gm.GroupManager[string]{GroupSecretKey: *gsk, GroupPublicKey: *gpk, DB: db, MaxPeriods: g.MaxPeriods}
	afterRestart, err := restarted.QueryRL(3, 4, 3)
	require.NoError(t, err)
	require.Greater(t, afterRestart.Entries[0].Version, updated.Entries[0].Version)
	empty, err := g.QueryRL(5, 6, 5)
	require.NoError(t, err)
	require.Len(t, empty.Entries, 1)
	require.Len(t, empty.Entries[0].Accumulators[0].Nyms, 2)
	insert(88, 3, 2)
	_, err = g.QueryRL(3, 4, 3)
	require.ErrorContains(t, err, "RL is too large")
	_, err = g.QueryRL(4, 4, 4)
	require.Error(t, err)
}
