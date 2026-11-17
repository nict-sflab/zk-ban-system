package testutil

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/akakou/zk-ban/circuit"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	"github.com/akakou/zk-ban/snark"
	"github.com/akakou/zk-ban/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/stretchr/testify/require"
)

func PrepareKeys(t testing.TB) (*witness.GroupSecretKey, *witness.GroupPublicKey) {
	t.Helper()
	previous := dump.KeyPath
	dump.KeyPath = t.TempDir() + string(filepath.Separator)
	t.Cleanup(func() { dump.KeyPath = previous })
	gsk, gpk, err := witness.RandomGroupKeyPair()
	require.NoError(t, err)
	circuits := []struct {
		name, protocol string
		circuit        frontend.Circuit
	}{
		{"", "join", &circuit.JoinRequestCircuit{}},
		{"", "sign", &circuit.SignCircuit{}},
		{"sample", "update", &circuit.UpdateCircuit{}},
		{"sample", "non-revocation", circuit.NewNonRevocationCircuit(gpk)},
	}
	for _, c := range circuits {
		t.Log("setting up", c.protocol)
		params, err := snark.InitSNARK(c.circuit)
		require.NoError(t, err)
		dump.DumpSafeKeys(c.name, c.protocol, params)
		load.ReDumpUserKey(c.name, c.protocol)
		if c.protocol == "non-revocation" {
			filename := dump.FileName(c.name, c.protocol, dump.CircuitFileNameFormat, nil) + ".gpk"
			require.NoError(t, os.WriteFile(filename, append([]byte{circuit.NonRevocationCircuitVersion}, gpk.Bytes()...), 0o644))
		}
	}
	dump.DumpMetadata("sample")
	return gsk, gpk
}
