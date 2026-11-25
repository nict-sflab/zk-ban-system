package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

var periodLength int64
var updateInterval time.Duration

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run switch at period boundaries and update credentials at random intervals",
	RunE: func(cmd *cobra.Command, args []string) error {
		if periodLength <= 0 || updateInterval <= 0 {
			return fmt.Errorf("period_len and update_interval must be positive")
		}
		dump.KeyPath = KeyPath + "/"
		utils.PeriodUnit = time.Duration(periodLength)
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		done := make(chan error, 2)
		go func() {
			maxWait := big.NewInt(int64(updateInterval))
			for {
				r, err := rand.Int(rand.Reader, maxWait)
				if err != nil {
					done <- err
					return
				}
				timer := time.NewTimer(time.Duration(r.Int64()))
				select {
				case <-ctx.Done():
					timer.Stop()
					done <- ctx.Err()
					return
				case <-timer.C:
				}

				err = update()
				if err != nil {
					fmt.Println(err)
				}
			}
		}()
		go func() {
			for {
				wait := utils.PeriodUnit - time.Duration(time.Now().UnixNano()%periodLength)
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					done <- ctx.Err()
					return
				case <-timer.C:
				}

				err := sync()
				if err != nil {
					fmt.Println(err)
				}
			}
		}()
		err := <-done
		cancel()
		<-done
		return err
	},
}
