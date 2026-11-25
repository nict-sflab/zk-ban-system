package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

var periodLength int64
var syncInterval time.Duration

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Generate sync proofs and update credentials in the background",
	RunE: func(cmd *cobra.Command, args []string) error {
		if periodLength <= 0 || syncInterval <= 0 {
			return fmt.Errorf("period_len and sync_interval must be positive")
		}
		dump.KeyPath = KeyPath + "/"
		utils.PeriodUnit = time.Duration(periodLength)
		for {
			bigSyncInterval := big.NewInt(int64(syncInterval))
			r, err := rand.Int(rand.Reader, bigSyncInterval)
			if err != nil {
				return err
			}
			randomTime := time.Duration(r.Int64())
			timer := time.NewTimer(randomTime)
			select {
			case <-cmd.Context().Done():
				timer.Stop()
				return cmd.Context().Err()
			case <-timer.C:
			}

			err = sync()
			if err != nil {
				fmt.Println(err)
			}

			err = update()
			if err != nil {
				fmt.Println(err)
			}
		}
	},
}
