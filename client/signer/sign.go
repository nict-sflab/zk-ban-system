package signer

import (
	"encoding/base64"
	neturl "net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/serv/verifier"
)

func Sign(message []byte, count int64, signer, gpk []byte, url string, cache ...*coresigner.SyncState) ([]byte, error) {
	parsed, err := neturl.Parse(url)
	if err != nil {
		return nil, err
	}
	rlURL := parsed.ResolveReference(&neturl.URL{Path: verifier.AUTH_REVOCATION_LIST_PATH})
	rl, err := utils.FetchBinaryWithGET(rlURL.String())
	if err != nil {
		return nil, err
	}
	signature, err := coresigner.Sign(message, count, signer, gpk, rl, cache...)
	if err != nil {
		return nil, err
	}

	signatureStr := base64.URLEncoding.EncodeToString(signature)

	query := parsed.Query()
	query.Add("signature", signatureStr)
	parsed.RawQuery = query.Encode()

	return utils.FetchBinaryWithGET(parsed.String())
}
