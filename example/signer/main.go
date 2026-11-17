package main

import (
	"github.com/akakou/zk-ban-system/utils"
)

const SIGNER_PATH = "./signer.gob"
const GPK_PATH = "./gpk.bin"

const DEFAULT_KEY_PATH = "../../dump"

var KeyPath = ""

func main() {
	utils.PeriodUnit = 120000000000
	rootCmd.Execute()
}
