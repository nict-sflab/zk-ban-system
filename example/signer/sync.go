package main

import (
	"github.com/akakou/zk-ban-system/client/signer"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

func sync() error {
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
	_, syncErr := signer.Sync(config, gpk, gmBase, "switch", state)
	if err := writeSyncState(state); err != nil {
		return err
	}
	return syncErr
}

var switchCmd = &cobra.Command{
	Use:     "switch",
	Aliases: []string{"sync"},
	Short:   "Cache sync proofs for revocations from the previous period",
	RunE: func(cmd *cobra.Command, args []string) error {
		dump.KeyPath = KeyPath + "/"
		return sync()
	},
}
