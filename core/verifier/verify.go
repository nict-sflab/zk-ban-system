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
	err := verifier.PreparedVerifyingKey.VerifierKey.VerifyPrepared(
		verifier.PreparedVerifyingKey.Prepared,
		primitives.BigIntFromBytes(signature.Message), signature.Signature)

	return err
}
