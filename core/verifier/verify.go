package verifier

import (
	"fmt"

	corecore "github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/primitives"
)

func (verifier *Verifier) Verify(signature *corecore.Signature, period int64) error {
	if verifier.PreparedVerifyingKey == nil || verifier.Period != period {
		return fmt.Errorf("authentication precomputes are not ready for period %d", period)
	}
	if signature == nil || signature.Signature == nil || signature.Signature.Commit == nil || signature.Signature.Commit.Nym == nil || signature.Signature.Commit.Sigma == nil || signature.Signature.Proof == nil {
		return fmt.Errorf("incomplete signature")
	}
	err := verifier.PreparedVerifyingKey.verifierKey.VerifyPrepared(
		verifier.PreparedVerifyingKey.prepared,
		primitives.BigIntFromBytes(signature.Message), signature.Signature)

	return err
}
