package main

import (
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/test"
)

func main() {
	rl := test.EmptyGaussianRevocationList(30, 30000)
	dump.DumpBasicKeys(rl.Sizes(), dump.DumpSafeKeys)
	dump.DumpUpdateKeys("sample", rl.Sizes(), dump.DumpSafeKeys)
}
