package core_test

import (
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm"
	"github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban-system/internal/testutil"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/primitives"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/stretchr/testify/require"
)

func TestAll(t *testing.T) {
	gsk, gpk := testutil.PrepareKeys(t)
	g, err := gm.Default[string](gsk.Bytes(), &gm.DBConfig{Type: "sqlite3", Config: "file:core-test?mode=memory&cache=shared&_fk=1"})
	require.NoError(t, err)
	t.Cleanup(g.DB.Close)
	vk, err := load.LoadBasicGroupManagerKey("sign")
	require.NoError(t, err)
	auth, err := g.PrecomputesForToday(1, false)
	require.NoError(t, err)
	// Exercise the actual GM-to-verifier wire format.
	wire, err := codec.Marshal(auth)
	require.NoError(t, err)
	var received verifier.PreparedAuthSnarkVerifier
	require.NoError(t, codec.Unmarshal(wire, &received))
	v, err := verifier.DefaultVerifier(gpk, vk, &received)
	require.NoError(t, err)
	_, err = codec.Marshal(v.PreparedVerifyingKey)
	require.NoError(t, err)

	join := func(id string) []byte {
		request, state, err := signer.RequestJoin(1, id)
		require.NoError(t, err)
		var req core.JoinRequest[string]
		require.NoError(t, codec.Unmarshal(request, &req))
		credential, err := g.IssueCredential(id, &req, 1)
		require.NoError(t, err)
		_, err = g.IssueCredential(id, &req, 1)
		require.ErrorIs(t, err, gm.ErrAlreadyRegisterd)
		raw, err := base64.URLEncoding.DecodeString(credential)
		require.NoError(t, err)
		state, err = signer.SetCredential(raw, 1, state)
		require.NoError(t, err)
		return state
	}
	alice, bob := join("alice"), join("bob")
	requestUpdate := func(list *witness.RevocationList, state []byte, after int64) ([]byte, error) {
		proofs, err := signer.Sync(state, gpk.Bytes(), *list, nil)
		if err != nil {
			return nil, err
		}
		return signer.RequestUpdate(state, after, gpk.Bytes(), proofs)
	}
	sign := func(state []byte, context *verifier.PreparedAuthSnarkVerifier) *core.Signature {
		list, err := g.QueryAuthRL(context.Period)
		require.NoError(t, err)
		proofs, err := signer.Sync(state, gpk.Bytes(), *list, nil)
		require.NoError(t, err)
		raw, err := signer.Sign([]byte("hello"), 1, state, gpk.Bytes(), proofs)
		require.NoError(t, err)
		var sig core.Signature
		require.NoError(t, codec.Unmarshal(raw, &sig))
		return &sig
	}
	aliceSig, bobSig := sign(alice, auth), sign(bob, auth)
	require.NoError(t, v.Verify(aliceSig, 1))
	require.NoError(t, v.Verify(bobSig, 1))
	// Reject non-canonical nyms before reducing the public inputs modulo q.
	originalNym := bobSig.Signature.Commit.Nym
	for _, nym := range []*big.Int{
		new(big.Int).Sub(&originalNym.Int, fr.Modulus()),
		new(big.Int).Add(&originalNym.Int, fr.Modulus()),
	} {
		bobSig.Signature.Commit.Nym = &primitives.BigInt{Int: *nym}
		wire, err := codec.Marshal(bobSig)
		require.NoError(t, err)
		var received core.Signature
		require.NoError(t, codec.Unmarshal(wire, &received))
		require.ErrorContains(t, v.Verify(&received, 1), "invalid nym")
	}
	bobSig.Signature.Commit.Nym = originalNym
	require.NoError(t, v.Verify(bobSig, 1))
	tampered := *bobSig
	tampered.Message = []byte("changed")
	require.Error(t, v.Verify(&tampered, 1))
	require.Error(t, v.Verify(bobSig, 2))
	require.Error(t, v.Verify(&core.Signature{}, 1))
	_, otherKey, err := witness.RandomGroupKeyPair()
	require.NoError(t, err)
	_, err = core.LoadSyncKey(otherKey)
	require.ErrorContains(t, err, "regeneration")

	// Precomputation before a same-period revocation must not freeze updates.
	_, err = g.ReadyUpdateVerifyKey(core.KeyIndex{First: 3, Second: 1})
	require.NoError(t, err)
	oldRL, err := g.QueryUpdateRL(1, 3)
	require.NoError(t, err)
	staleUpdate, err := requestUpdate(oldRL, alice, 3)
	require.NoError(t, err)
	_, err = g.DB.Client.Revocation.Create().
		SetNym(aliceSig.Signature.Commit.Nym.Bytes()).
		SetSignedPeriod(1).SetRevokedPeriod(1).Save(*g.DB.Ctx)
	require.NoError(t, err)
	auth, err = g.PrecomputesForToday(1, true)
	require.NoError(t, err)
	_, err = v.Update(auth)
	require.NoError(t, err)
	require.Error(t, v.Verify(aliceSig, 1))
	require.Error(t, v.Verify(bobSig, 1))
	list, err := g.QueryAuthRL(1)
	require.NoError(t, err)
	_, err = signer.Sync(alice, gpk.Bytes(), *list, nil)
	require.Error(t, err)
	require.NoError(t, v.Verify(sign(bob, auth), 1))
	var stale core.UpdateRequest
	require.NoError(t, codec.Unmarshal(staleUpdate, &stale))
	_, err = g.UpdateCredential(&stale, 3)
	require.Error(t, err)

	updateRL, err := g.QueryUpdateRL(1, 2)
	require.NoError(t, err)
	_, err = requestUpdate(updateRL, alice, 2)
	require.NoError(t, err)
	request, err := requestUpdate(updateRL, bob, 2)
	require.NoError(t, err)
	var update core.UpdateRequest
	require.NoError(t, codec.Unmarshal(request, &update))
	credential, err := g.UpdateCredential(&update, 2)
	require.NoError(t, err)
	repeated, err := g.UpdateCredential(&update, 2)
	require.NoError(t, err)
	require.Equal(t, credential, repeated)
	// The lookup-only request carries no fabricated proof and uses its argument.
	lookup, err := signer.RequestCheckUpdateIsExist(bob, 2)
	require.NoError(t, err)
	var check core.UpdateRequest
	require.NoError(t, codec.Unmarshal(lookup, &check))
	require.Nil(t, check.UpdateRequest.Proof)
	found, err := g.UpdateCredential(&check, 2)
	require.NoError(t, err)
	require.Equal(t, credential, found)

	reused, err := requestUpdate(updateRL, bob, 3)
	require.NoError(t, err)
	require.NoError(t, codec.Unmarshal(reused, &update))
	_, err = g.UpdateCredential(&update, 3)
	require.ErrorIs(t, err, gm.ErrTicketAlreadyUsed)
	rawCredential, err := base64.URLEncoding.DecodeString(credential)
	require.NoError(t, err)
	bob, err = signer.SetCredential(rawCredential, 2, bob)
	require.NoError(t, err)
	nextRL, err := g.QueryUpdateRL(2, 3)
	require.NoError(t, err)
	request, err = requestUpdate(nextRL, bob, 3)
	require.NoError(t, err)
	require.NoError(t, codec.Unmarshal(request, &update))
	_, err = g.UpdateCredential(&update, 3)
	require.NoError(t, err)
}
