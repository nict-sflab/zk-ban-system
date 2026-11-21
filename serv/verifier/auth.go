package verifier

import "github.com/labstack/echo/v4"

func (serv *VerifierServer) AuthEndpoint() func(c echo.Context) error {
	return func(c echo.Context) error {
		c.Response().Header().Set("Cache-Control", "no-store")

		nonce := c.QueryParam("nonce")
		_, exist := serv.Nonces.Load(nonce)

		if exist {
			return c.String(200, "OK")
		}
		return c.String(200, "Reject")
	}
}
