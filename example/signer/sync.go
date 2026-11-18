package main

import (
	"github.com/akakou/zk-ban-system/client/signer"
	"github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

func sync() error {
	dump.KeyPath = KeyPath + "/"
	config, err := readFile(SIGNER_PATH)
	if err != nil {
		return err
	}
	gpk, err := readFile(GPK_PATH)
	if err != nil {
		return err
	}
	state, err := readSyncState()
	if err != nil {
		return err
	}
	syncErr := signer.Sync(config, gpk, verifierURL, gmBase+gm.REVOCATION_LIST_PATH, state)
	if err := writeSyncState(state); err != nil {
		return err
	}
	return syncErr
}

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Prepare and cache non-revocation proofs for signing and credential updates",
	RunE: func(cmd *cobra.Command, args []string) error {
		return sync()
	},
}
