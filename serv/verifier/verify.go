package verifier

import (
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

func (serv *VerifierServer) VerifyEndpoint() func(c echo.Context) error {
	return func(c echo.Context) error {
		sigString := c.QueryParam("signature")
		period := utils.Period()

		var signature core.Signature
		err := codec.UnmarshalBase64(sigString, &signature)
		if err != nil {
			return err
		}

		v, err := serv.authentication(period, false)
		if err != nil {
			return err
		}

		fmt.Printf("\n%v\nPeriod: %v\n\n", sigString, period)

		err = v.Verify(&signature, period)
		if err != nil {
			return err
		}

		serv.Nonces.Store(string(signature.Message), struct{}{})

		return c.String(200, "ok")
	}
}
