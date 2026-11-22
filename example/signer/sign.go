package main

import (
	"fmt"
	"log"

	"github.com/akakou/zk-ban-system/client/signer"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

var message string
var count int64
var verifierURL string

var signCmd = &cobra.Command{
	Use:   "sign",
	Short: "Sign process in zk-ban",
	Run: func(cmd *cobra.Command, args []string) {
		dump.KeyPath = KeyPath + "/"

		config, err := readFile(SIGNER_PATH)
		if err != nil {
			log.Fatal(err)
		}

		gpk, err := readFile(GPK_PATH)
		if err != nil {
			log.Fatal(err)
		}

		state, err := readSyncState()
		if err != nil {
			log.Fatal(err)
		}
		res, signErr := signer.Sign([]byte(message), count, config, gpk, verifierURL, gmBase, state)
		if err := writeSyncState(state); err != nil {
			log.Fatal(err)
		}
		if signErr != nil {
			log.Fatal(signErr)
		}

		fmt.Printf("%s\n", res)
	},
}
