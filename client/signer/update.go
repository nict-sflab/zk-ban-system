package signer

import (
	signerutils "github.com/akakou/zk-ban-system/client/utils"
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/utils"
)

func RequestUpdate(signer, gpk []byte, url string, cache ...*coresigner.SyncProofs) ([]byte, error) {
	now := utils.Period()
	state, err := coresigner.LoadState(signer, now)
	if err != nil {
		return nil, err
	}
	if state.Period > now || state.NextCredential != nil {
		return signer, nil
	}
	after := now
	if state.Period == now {
		after++
	}

	req, err := coresigner.RequestCheckUpdateIsExist(signer, after)
	if err != nil {
		return nil, err
	}

	cred, err := signerutils.FetchBase64WithPOST(req, url)
	if err != nil {
		rl, err := FetchRevocationList(url, state.Period)
		if err != nil {
			return nil, err
		}
		req, err := coresigner.RequestUpdate(rl, signer, after, gpk, cache...)
		if err != nil {
			return nil, err
		}

		cred, err = signerutils.FetchBase64WithPOST(req, url)
		if err != nil {
			return nil, err
		}
	}

	return coresigner.SetCredential(cred, after, signer)
}
