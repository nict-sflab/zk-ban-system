package signer

import (
	"net/url"
	"strconv"

	"github.com/akakou/zk-ban-system/client/utils"
	"github.com/akakou/zk-ban-system/serv/gm"
)

func FetchGroupPublicKey(url string) ([]byte, error) {
	return utils.FetchBase64WithGET(url)
}

func FetchRevocationList(gmURL, mode string, before ...int64) ([]byte, error) {
	parsed, err := url.Parse(gmURL)
	if err != nil {
		return nil, err
	}
	parsed.Path = gm.REVOCATION_LIST_PATH
	query := parsed.Query()
	query.Set("mode", mode)
	query.Del("before")
	if len(before) > 0 {
		query.Set("before", strconv.FormatInt(before[0], 10))
	}
	parsed.RawQuery = query.Encode()
	return utils.FetchBinaryWithGET(parsed.String())
}
