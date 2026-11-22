package main

import (
	"io"
	"os"
	"path/filepath"

	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/utils/codec"
)

func writeFile(buf []byte, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(buf)
	return err
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}

	return buf, nil
}

func readSyncState() (*coresigner.SyncProofs, error) {
	state := &coresigner.SyncProofs{}
	buf, err := os.ReadFile(SYNC_PATH)
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if err := codec.Unmarshal(buf, state); err != nil {
		return nil, err
	}
	return state, nil
}

func writeSyncState(state *coresigner.SyncProofs) error {
	buf, err := codec.Marshal(state)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(SYNC_PATH), ".sync-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(buf); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), SYNC_PATH)
}
