package zkbansystem

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/akakou/zk-ban-system/client/signer"
	clientutils "github.com/akakou/zk-ban-system/client/utils"
	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	"github.com/akakou/zk-ban-system/example/gm/extension"
	"github.com/akakou/zk-ban-system/internal/testutil"
	gmserv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/serv/verifier"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/load"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestSystem(t *testing.T) {
	var period atomic.Int64
	period.Store(100)
	previous := utils.Period
	utils.Period = period.Load
	t.Cleanup(func() { utils.Period = previous })
	gsk, gpk := testutil.PrepareKeys(t)
	g, err := gm.Default[string](gsk.Bytes(), &gm.DBConfig{Type: "sqlite3", Config: "file:http-test?mode=memory&cache=shared&_fk=1"})
	require.NoError(t, err)
	t.Cleanup(g.DB.Close)
	gmServ := gmserv.GMServer[string]{GM: g, AuthToken: func(req *core.JoinRequest[string]) (string, error) { return req.Option, nil }}
	gmEcho := echo.New()
	gmServ.SetupEchoServer(gmEcho)
	gmEcho.GET("/bulk_revoke", extension.BulkRevokeEndpoint(&gmServ))
	gmEcho.GET("/revoke", func(c echo.Context) error {
		var sig core.Signature
		if err := codec.UnmarshalBase64(c.QueryParam("signature"), &sig); err != nil {
			return err
		}
		now := int(period.Load())
		if _, err := g.DB.Client.Revocation.Create().SetNym(sig.Signature.Commit.Nym.Bytes()).
			SetSignedPeriod(now).SetRevokedPeriod(now).Save(*g.DB.Ctx); err != nil {
			return err
		}
		auth, err := g.PrecomputesForToday(int64(now), true)
		if err != nil {
			return err
		}
		buf, err := codec.Marshal(auth)
		if err != nil {
			return err
		}
		return c.Blob(http.StatusOK, "application/octet-stream", buf)
	})
	gmHTTP := httptest.NewServer(gmEcho)
	t.Cleanup(gmHTTP.Close)
	vk, err := load.LoadBasicGroupManagerKey("sign")
	require.NoError(t, err)
	verifierServ := verifier.NewVerifierServer(&coreverifier.Verifier{GroupPublicKey: gpk, VerifyingKey: vk}, gmHTTP.URL+gmserv.AUTH_PRECOMPUTES_PATH)
	verifierEcho := echo.New()
	verifierServ.SetupEchoServer(verifierEcho)
	verifierHTTP := httptest.NewServer(verifierEcho)
	t.Cleanup(verifierHTTP.Close)

	alice, err := signer.RequestJoin("alice", gmHTTP.URL+gmserv.ISSUE_CREDENTIAL_PATH)
	require.NoError(t, err)
	bob, err := signer.RequestJoin("bob", gmHTTP.URL+gmserv.ISSUE_CREDENTIAL_PATH)
	require.NoError(t, err)
	_, err = signer.RequestJoin("alice", gmHTTP.URL+gmserv.ISSUE_CREDENTIAL_PATH)
	require.Error(t, err)
	publicKey, err := signer.FetchGroupPublicKey(gmHTTP.URL + gmserv.GROUP_PUBLIC_KEY_PATH)
	require.NoError(t, err)
	require.Equal(t, gpk.Bytes(), publicKey)
	_, err = signer.Sign([]byte("hello"), 1, alice, publicKey, verifierHTTP.URL+"/verify")
	require.NoError(t, err)
	rl, err := clientutils.FetchBinaryWithGET(verifierHTTP.URL + verifier.AUTH_REVOCATION_LIST_PATH)
	require.NoError(t, err)
	raw, err := coresigner.Sign([]byte("revoke me"), 1, alice, publicKey, rl)
	require.NoError(t, err)
	var sig core.Signature
	require.NoError(t, codec.Unmarshal(raw, &sig))
	encoded, err := codec.MarshalBase64(&sig)
	require.NoError(t, err)
	_, err = clientutils.FetchBinaryWithGET(verifierHTTP.URL + "/revoke?period=100&signature=" + url.QueryEscape(encoded))
	require.NoError(t, err)
	_, err = clientutils.FetchBinaryWithGET(verifierHTTP.URL + "/verify?signature=" + url.QueryEscape(encoded))
	require.Error(t, err)
	_, err = signer.Sign([]byte("hello"), 2, alice, publicKey, verifierHTTP.URL+"/verify")
	require.Error(t, err)
	_, err = signer.Sign([]byte("hello"), 2, bob, publicKey, verifierHTTP.URL+"/verify")
	require.NoError(t, err)
	_, err = clientutils.FetchBinaryWithGET(verifierHTTP.URL + "/bulk_revoke?T=2&deltaL=9")
	require.NoError(t, err)
	_, err = signer.Sign([]byte("after bulk revocation"), 2, bob, publicKey, verifierHTTP.URL+"/verify")
	require.NoError(t, err)

	period.Store(101)
	updateRL, err := signer.FetchRevocationList(bob, gmHTTP.URL+gmserv.REVOCATION_LIST_PATH)
	require.NoError(t, err)
	_, err = signer.RequestUpdate(alice, updateRL, publicKey, gmHTTP.URL+gmserv.UPDATE_CREDENTIAL_PATH)
	require.Error(t, err)
	updated, err := signer.RequestUpdate(bob, updateRL, publicKey, gmHTTP.URL+gmserv.UPDATE_CREDENTIAL_PATH)
	require.NoError(t, err)
	repeated, err := signer.RequestUpdate(bob, updateRL, publicKey, gmHTTP.URL+gmserv.UPDATE_CREDENTIAL_PATH)
	require.NoError(t, err)
	require.Equal(t, updated, repeated)
	_, err = signer.Sign([]byte("new period"), 2, updated, publicKey, verifierHTTP.URL+"/verify")
	require.NoError(t, err)
	period.Store(102)
	nextRL, err := signer.FetchRevocationList(updated, gmHTTP.URL+gmserv.REVOCATION_LIST_PATH)
	require.NoError(t, err)
	_, err = signer.RequestUpdate(updated, nextRL, publicKey, gmHTTP.URL+gmserv.UPDATE_CREDENTIAL_PATH)
	require.NoError(t, err)
}
