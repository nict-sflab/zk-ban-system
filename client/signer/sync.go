package signer

import (
	neturl "net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/serv/verifier"
	periodutils "github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	zkbanw "github.com/akakou/zk-ban/witness"
)

func Sync(signer, gpk []byte, authURL, updateRLURL string, state *coresigner.SyncState) error {
	parsed, err := neturl.Parse(authURL)
	if err != nil {
		return err
	}
	rlURL := parsed.ResolveReference(&neturl.URL{Path: verifier.AUTH_REVOCATION_LIST_PATH})
	rl, err := utils.FetchBinaryWithGET(rlURL.String())
	if err != nil {
		return err
	}
	if err := coresigner.Sync(signer, gpk, rl, state); err != nil {
		return err
	}
	var signerObj zkbanw.Signer
	if err := codec.Unmarshal(signer, &signerObj); err != nil {
		return err
	}
	if signerObj.Period >= periodutils.Period() {
		return nil
	}
	rl, err = FetchRevocationList(signer, updateRLURL)
	if err != nil {
		return err
	}
	return coresigner.Sync(signer, gpk, rl, state)
}
