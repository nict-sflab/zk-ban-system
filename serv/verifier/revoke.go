package verifier

import (
	"fmt"
	"net/url"

	"github.com/akakou/zk-ban-system/client/utils"
	coreverifier "github.com/akakou/zk-ban-system/core/verifier"
	periodutils "github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

// RevokeEndpoint sends the revocation to the GM and installs the precomputes
// returned in that response before acknowledging the request.
func (serv *VerifierServer) RevokeEndpoint() func(c echo.Context) error {
	return func(c echo.Context) (err error) {
		gmURL, err := url.Parse(serv.AuthPrecomputesURL)
		if err != nil {
			return err
		}
		gmURL = gmURL.ResolveReference(&url.URL{
			Path: c.Path(), RawQuery: c.Request().URL.RawQuery,
		})

		serv.Mutex.Lock()
		defer func() {
			// The GM may have recorded the revocation even if its response failed.
			if err != nil {
				serv.Verifier.PreparedVerifyingKey = nil
			}
			serv.Mutex.Unlock()
		}()
		buf, err := utils.FetchBinaryWithGET(gmURL.String())
		if err != nil {
			return err
		}
		var auth coreverifier.PreparedAuthSnarkVerifier
		if err := codec.Unmarshal(buf, &auth); err != nil {
			return err
		}
		period := periodutils.Period()
		if auth.Period != period {
			return fmt.Errorf("GM authentication period is %d, expected %d", auth.Period, period)
		}
		if _, err := serv.Verifier.Update(&auth); err != nil {
			return err
		}
		return c.String(200, "ok")
	}
}
