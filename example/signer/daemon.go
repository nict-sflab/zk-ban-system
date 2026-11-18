package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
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
		past := signer.Period
		for {
			r, err := rand.Int(rand.Reader, big.NewInt(int64(syncInterval)))
			if err != nil {
				return err
			}
			timer := time.NewTimer(time.Duration(r.Int64()))
			select {
			case <-cmd.Context().Done():
				timer.Stop()
				return cmd.Context().Err()
			case <-timer.C:
			}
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
		}
	},
}
