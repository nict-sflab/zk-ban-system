package main

import (
	"errors"
	"flag"
	"log"
	"os"

	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/witness"
)

func main() {
	gskPath := flag.String("gsk", "group-secret.key", "GM secret key path (created if absent)")
	flag.Parse()
	key, err := os.ReadFile(*gskPath)
	if errors.Is(err, os.ErrNotExist) {
		gsk, _, keyErr := witness.RandomGroupKeyPair()
		if keyErr != nil {
			log.Fatal(keyErr)
		}
		key = gsk.Bytes()
		file, createErr := os.OpenFile(*gskPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if createErr != nil {
			log.Fatal(createErr)
		}
		_, err = file.Write(key)
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
	}
	if err != nil {
		log.Fatal(err)
	}
	gsk, err := witness.GroupSecretKeyFromBytes(key)
	if err != nil {
		log.Fatal(err)
	}
	gpk := &witness.GroupPublicKey{PublicKey: gsk.Public()}
	dump.DumpBasicKeys(dump.DumpSafeKeys)
	dump.DumpSyncKeys("sample", gpk, dump.DumpSafeKeys)
	dump.DumpMetadata("sample")
}
