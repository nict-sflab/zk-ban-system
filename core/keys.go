package core

import (
	"bytes"
	"fmt"
	"os"

	"github.com/akakou/zk-ban/circuit"
	zkbancore "github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
)

type KeyIndex struct {
	First, Second int64
}

const SyncKeyName = "sample"

func LoadSyncKey(gpk *witness.GroupPublicKey) (*snark.SyncVerifyingKey, error) {
	fixedKey, err := os.ReadFile(dump.FileName(SyncKeyName, "sync", dump.CircuitFileNameFormat, nil) + ".gpk")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(fixedKey, append([]byte{circuit.SyncCircuitVersion}, gpk.Bytes()...)) {
		return nil, fmt.Errorf("sync keys require regeneration for this group and circuit")
	}
	size, err := load.LoadGroupManagerMetadata(SyncKeyName)
	if err != nil {
		return nil, err
	}
	if size[1] != zkbancore.MaxSession {
		return nil, fmt.Errorf("sync keys use %d sessions, expected %d", size[1], zkbancore.MaxSession)
	}
	vk, err := load.LoadGroupManagerKey(SyncKeyName, "sync")
	if err != nil {
		return nil, err
	}
	params, err := snark.NewSyncParams(&snark.SnarkParams{VerifyKey: *vk})
	if err != nil {
		return nil, err
	}
	return params.VerifyKey, nil
}

func LoadSyncProver(gpk *witness.GroupPublicKey) (*snark.SyncParams, error) {
	key, err := LoadSyncKey(gpk)
	if err != nil {
		return nil, err
	}
	prover, err := load.LoadUserKey(SyncKeyName, "sync")
	if err != nil {
		return nil, err
	}
	return &snark.SyncParams{
		SnarkParams: &snark.SnarkParams{
			ConstraintSystem: prover.ConstraintSystem,
			ProveKey:         prover.ProveKey,
			VerifyKey:        prover.VerifyKey,
		},
		VerifyKey: key,
	}, nil
}
