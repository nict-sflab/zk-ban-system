package main

import (
	"io"
	"maps"
	"os"
	"path/filepath"
	stdsync "sync"

	coresigner "github.com/akakou/zk-ban-system/core/signer"
	"github.com/akakou/zk-ban-system/utils/codec"
)

var stateFilesMu stdsync.Mutex

func writeFile(buf []byte, path string) error {
	stateFilesMu.Lock()
	defer stateFilesMu.Unlock()
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(buf)
	return err
}

func readFile(path string) ([]byte, error) {
	stateFilesMu.Lock()
	defer stateFilesMu.Unlock()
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

func readSyncState() (*coresigner.SyncState, error) {
	state := &coresigner.SyncState{}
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

func writeSyncState(state *coresigner.SyncState) error {
	stateFilesMu.Lock()
	defer stateFilesMu.Unlock()
	latest, err := readSyncState()
	if err != nil {
		return err
	}
	if state.Period > latest.Period || state.Period == latest.Period && len(state.PreviousProofs) > 0 {
		latest.Period = state.Period
		latest.PreviousProofs = state.PreviousProofs
	}
	if latest.Cache == nil {
		latest.Cache = state.Cache
	} else {
		for period, proofs := range state.Cache {
			if latest.Cache[period] == nil {
				latest.Cache[period] = proofs
			} else {
				maps.Copy(latest.Cache[period], proofs)
			}
		}
	}
	buf, err := codec.Marshal(latest)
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
