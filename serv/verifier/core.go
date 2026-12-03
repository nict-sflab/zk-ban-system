package verifier

import (
	"sync"

	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
)

type VerifierServer struct {
	Verifier           *coreverifier.Verifier
	AuthPrecomputesURL string
	Mutex              sync.Mutex
	Nonces             sync.Map
}

func NewVerifierServer(verifier *coreverifier.Verifier, authPrecomputesURL string) *VerifierServer {
	return &VerifierServer{
		Verifier:           verifier,
		AuthPrecomputesURL: authPrecomputesURL,
	}
}
