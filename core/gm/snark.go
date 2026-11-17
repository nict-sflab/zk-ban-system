package gm

import (
	"errors"
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban/precomputes"
	"github.com/akakou/zk-ban/snark"
)

type PreparedUpdateSnarkVerifier struct {
	VerifierKey    *precomputes.PreparedUpdateRequestVerifyingKey
	Prepared       precomputes.PreparedInputs
	RevocationList core.RevocationList
}

var errRLTooLarge = errors.New("RL is too large")

func SelectProperVerifier(verifierKeys core.SizedVerifyingKeys, rlSize *core.RevocationListSize) (*snark.SizedSnarkVerifier, error) {
	var selected *snark.SizedSnarkVerifier
	for _, vk := range verifierKeys {
		if rlSize[0] > vk.RLSize[0] || rlSize[1] != vk.RLSize[1] {
			continue
		}
		if selected == nil || vk.RLSize[0] < selected.RLSize[0] {
			selected = vk
		}
	}
	if selected == nil {
		return nil, fmt.Errorf("%w: %v", errRLTooLarge, *rlSize)
	}
	return selected, nil
}
