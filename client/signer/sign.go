package signer

import (
	"encoding/base64"
	neturl "net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
)

func Sign(message []byte, count int64, signer, gpk []byte, url, gmURL string, cache ...*coresigner.SyncProofs) ([]byte, error) {
	parsed, err := neturl.Parse(url)
	if err != nil {
		return nil, err
	}
	rl, err := FetchRevocationList(gmURL)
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
