package verifier

import (
	"fmt"
	"slices"

	corecore "github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/primitives"
	"linkg16"
)

func (verifier *Verifier) Verify(signature *corecore.Signature, period int64) error {
	if verifier.PreparedVerifyingKey == nil || verifier.Period != period {
		return fmt.Errorf("authentication precomputes are not ready for period %d", period)
	}
	if signature == nil || signature.Signature == nil || signature.Signature.Commit == nil || signature.Signature.Commit.Nym == nil || signature.Signature.Commit.Sigma == nil || signature.Signature.Proof == nil {
		return fmt.Errorf("incomplete signature")
	}
	if err := signature.ValidateNym(); err != nil {
		return err
	}
	inputs := slices.Clone(verifier.PreparedVerifyingKey.PublicInputs)
	inputs[0] = slices.Clone(inputs[0])
	inputs[0][0].SetBigInt(&signature.Signature.Commit.Nym.Int)
	inputs[0][1].SetBigInt(&signature.Signature.Commit.Sigma.Int)
	inputs[0][2].SetBigInt(&primitives.BigIntFromBytes(signature.Message).Int)
	return linkg16.Verify(signature.Signature.Proof, verifier.verifierKeys, inputs)
}
