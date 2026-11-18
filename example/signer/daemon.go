package main

import (
	"fmt"
	"time"

	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/witness"
	"github.com/spf13/cobra"
)

var periodLength int64
var syncInterval time.Duration

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Sync non-revocation proofs and update credentials in the background",
	RunE: func(cmd *cobra.Command, args []string) error {
		if periodLength <= 0 || syncInterval <= 0 {
			return fmt.Errorf("period_len and sync_interval must be positive")
		}
		dump.KeyPath = KeyPath + "/"
		utils.PeriodUnit = time.Duration(periodLength)
		config, err := readFile(SIGNER_PATH)
		if err != nil {
			return err
		}
		var signer witness.Signer
		if err := codec.Unmarshal(config, &signer); err != nil {
			return err
		}
		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()
		past := signer.Period
		for {
			if err := sync(); err != nil {
				fmt.Println(err)
			}
			now := utils.Period()
			if past < now {
				if err := update(); err != nil {
					fmt.Println(err)
				} else {
					past = now
				}
			}
			select {
			case <-cmd.Context().Done():
				return cmd.Context().Err()
			case <-ticker.C:
			}
		}
	},
}
