package main

import (
	"time"

	"github.com/akakou/zk-ban-system/utils"
)

const SIGNER_PATH = "./signer.gob"
const GPK_PATH = "./gpk.bin"
const SYNC_PATH = "./sync.gob"

const DEFAULT_KEY_PATH = "../../dump"
const DEFAULT_PERIOD_LENGTH = 2 * time.Minute

var KeyPath = ""

func main() {
	utils.PeriodUnit = DEFAULT_PERIOD_LENGTH
	Execute()
}
