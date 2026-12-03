package verifier

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/akakou/zk-ban-system/client/utils"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	periodutils "github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
)

// authentication returns an immutable snapshot so proof verification can run
// concurrently while another request refreshes the GM's published context.
func (serv *VerifierServer) authentication(period int64, refresh bool) (*coreverifier.Verifier, error) {
	serv.Mutex.Lock()
	defer serv.Mutex.Unlock()

	if refresh || serv.Verifier.PreparedVerifyingKey == nil || serv.Verifier.Period != period {
		serv.Verifier.PreparedVerifyingKey = nil
		buf, err := utils.FetchBinaryWithGET(serv.AuthPrecomputesURL)
		if err != nil {
			return nil, err
		}
		var auth coreverifier.PreparedAuthSnarkVerifier
		if err := codec.Unmarshal(buf, &auth); err != nil {
			return nil, err
		}
		if auth.Period != period {
			return nil, fmt.Errorf("GM authentication period is %d, expected %d", auth.Period, period)
		}
		if _, err := serv.Verifier.Update(&auth); err != nil {
			return nil, err
		}
	}
	v := *serv.Verifier
	return &v, nil
}

func (serv *VerifierServer) RunPrecomputeDaemon(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		_, err := serv.authentication(periodutils.Period(), true)
		if err != nil {
			log.Printf("Failed to refresh authentication precomputes: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
