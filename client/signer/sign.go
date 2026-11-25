package signer

import (
	"encoding/base64"
	neturl "net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
)

func Sign(message []byte, count int64, signer, gpk []byte, url, gmURL string, cache ...*coresigner.SyncState) ([]byte, error) {
	parsed, err := neturl.Parse(url)
	if err != nil {
		return nil, err
	}
	state := &coresigner.SyncState{}
	if len(cache) > 0 && cache[0] != nil {
		state = cache[0]
	}
	proofs, err := Sync(signer, gpk, gmURL, "auth", state)
	if err != nil {
		return nil, err
	}
	signature, err := coresigner.Sign(message, count, signer, gpk, proofs)
	if err != nil {
		return nil, err
	}

	signatureStr := base64.URLEncoding.EncodeToString(signature)

	query := parsed.Query()
	query.Add("signature", signatureStr)
	parsed.RawQuery = query.Encode()

	return utils.FetchBinaryWithGET(parsed.String())
}
