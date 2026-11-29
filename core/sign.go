package core

import (
	"fmt"
	"math/big"

	zkban "github.com/akakou/zk-ban"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

type Signature struct {
	Signature *zkban.Signature
	Message   []byte
}

// The accumulator reserves 0 and q-1 as its boundary values.
var nymUpperBound = new(big.Int).Sub(fr.Modulus(), big.NewInt(1))

func (signature *Signature) ValidateNym() error {
	if signature == nil || signature.Signature == nil || signature.Signature.Commit == nil || signature.Signature.Commit.Nym == nil {
		return fmt.Errorf("missing nym")
	}
	nym := signature.Signature.Commit.Nym
	if nym.Sign() <= 0 || nym.Cmp(nymUpperBound) >= 0 {
		return fmt.Errorf("invalid nym: outside revocation accumulator bounds")
	}
	return nil
}
