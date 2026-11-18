package main

import (
	"fmt"
	"strings"

	"github.com/akakou/zk-ban-system/client/signer"
	"github.com/akakou/zk-ban-system/serv/gm"
	"github.com/spf13/cobra"
)

var downloadCmd = &cobra.Command{
	Use:   "download",
	Short: "Download and import proving keys from the GM",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		url := strings.TrimRight(gmBase, "/") + gm.PROVING_KEYS_PATH
		if err := signer.DownloadProvingKeys(url, KeyPath); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Proving keys downloaded to %s\n", KeyPath)
		return nil
	},
}
