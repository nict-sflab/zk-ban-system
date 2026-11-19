package signer

import (
	"fmt"
	"net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/serv/gm"
	periodutils "github.com/akakou/zk-ban-system/utils"
)

func FetchGroupPublicKey(url string) ([]byte, error) {
	return utils.FetchBase64WithGET(url)
}

func FetchRevocationList(signer []byte, u string) ([]byte, error) {
	signerObj, err := coresigner.LoadState(signer, periodutils.Period())
	if err != nil {
		return nil, err
	}

	uu, err := url.Parse(u)
	if err != nil {
		return nil, err
	}

	uu.Path = gm.REVOCATION_LIST_PATH
	query := uu.Query()
	query.Set("before", fmt.Sprintf("%d", signerObj.Period))
	uu.RawQuery = query.Encode()

	return utils.FetchBinaryWithGET(uu.String())
}
