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
	"github.com/consensys/gnark/backend/groth16"
)

type KeyIndex struct {
	First, Second int64
}

type ProvingKeys []*snark.SnarkProver

type VerifyingKeys []*groth16.VerifyingKey
type SizedVerifyingKeys []*snark.SizedSnarkVerifier

func LoadNonRevocationKey(name string, gpk *witness.GroupPublicKey) (*snark.NonRevocationVerifyingKey, error) {
	fixedKey, err := os.ReadFile(dump.FileName(name, "non-revocation", dump.CircuitFileNameFormat, nil) + ".gpk")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(fixedKey, append([]byte{circuit.NonRevocationCircuitVersion}, gpk.Bytes()...)) {
		return nil, fmt.Errorf("non-revocation keys %q require regeneration for this group and circuit", name)
	}
	size, err := load.LoadGroupManagerMetadata(name)
	if err != nil {
		return nil, err
	}
	if size[1] != zkbancore.MaxSession {
		return nil, fmt.Errorf("non-revocation keys %q use %d sessions, expected %d", name, size[1], zkbancore.MaxSession)
	}
	vk, err := load.LoadGroupManagerKey(name, "non-revocation")
	if err != nil {
		return nil, err
	}
	params, err := snark.NewNonRevocationParams(&snark.SnarkParams{VerifyKey: *vk}, size[0])
	if err != nil {
		return nil, err
	}
	return params.VerifyKey, nil
}

func LoadNonRevocationProver(name string, gpk *witness.GroupPublicKey) (*snark.NonRevocationParams, error) {
	key, err := LoadNonRevocationKey(name, gpk)
	if err != nil {
		return nil, err
	}
	prover, err := load.LoadUserKey(name, "non-revocation")
	if err != nil {
		return nil, err
	}
	return &snark.NonRevocationParams{
		SnarkParams: &snark.SnarkParams{
			ConstraintSystem: prover.ConstraintSystem,
			ProveKey:         prover.ProveKey,
			VerifyKey:        prover.VerifyKey,
		},
		VerifyKey: key,
	}, nil
}
