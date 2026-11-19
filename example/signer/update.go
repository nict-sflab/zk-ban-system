package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log"

	"github.com/akakou/zk-ban-system/client/signer"
	"github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban/dump"
	"github.com/spf13/cobra"
)

func update() error {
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
	res, updateErr := signer.RequestUpdate(config, gpk, gmBase+gm.UPDATE_CREDENTIAL_PATH, state)
	if err := writeSyncState(state); err != nil {
		return err
	}
	if updateErr != nil {
		return updateErr
	}
	if bytes.Equal(config, res) {
		return nil
	}

	err = writeFile(res, SIGNER_PATH)
	if err != nil {
		return err
	}

	encoded := base64.RawStdEncoding.EncodeToString(res)
	fmt.Printf("%s\n", encoded)

	return nil
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Update process in zk-ban",
	Run: func(cmd *cobra.Command, args []string) {
		err := update()
		if err != nil {
			log.Fatal(err)
		}
	},
}
