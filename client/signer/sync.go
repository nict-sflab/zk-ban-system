package signer

import (
	coresigner "github.com/akakou/zk-ban-system/core/signer"
	periodutils "github.com/akakou/zk-ban-system/utils"
)

func Sync(signer, gpk []byte, gmURL string, state *coresigner.SyncProofs) error {
	rl, err := FetchRevocationList(gmURL)
	if err != nil {
		return err
	}
	if err := coresigner.Sync(signer, gpk, rl, state); err != nil {
		return err
	}
	now := periodutils.Period()
	signerObj, err := coresigner.LoadState(signer, now)
	if err != nil {
		return err
	}
	if signerObj.Period > now || signerObj.NextCredential != nil {
		return nil
	}
	rl, err = FetchRevocationList(gmURL, signerObj.Period)
	if err != nil {
		return err
	}
	return coresigner.Sync(signer, gpk, rl, state)
}
