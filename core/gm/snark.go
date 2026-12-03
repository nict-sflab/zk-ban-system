package gm

import (
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/witness"
)

type PreparedUpdateSnarkVerifier struct {
	Prepared       precomputes.PreparedInputs
	RevocationList witness.RevocationList
}
