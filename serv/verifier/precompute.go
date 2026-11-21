package verifier

import (
	"fmt"

	"github.com/akakou/zk-ban-system/client/utils"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	periodutils "github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

// authentication returns an immutable snapshot so proof verification can run
// concurrently while another request refreshes the GM's published context.
func (serv *VerifierServer) authentication(period int64) (*coreverifier.Verifier, error) {
	serv.Mutex.Lock()
	defer serv.Mutex.Unlock()

	if serv.Verifier.PreparedVerifyingKey == nil || serv.Verifier.Period != period {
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

func (serv *VerifierServer) AuthRevocationListEndpoint() func(c echo.Context) error {
	return func(c echo.Context) error {
		v, err := serv.authentication(periodutils.Period())
		if err != nil {
			return err
		}
		buf, err := codec.Marshal(v.PreparedVerifyingKey.RevocationList)
		if err != nil {
			return err
		}
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(200, "application/octet-stream", buf)
	}
}
