package verifier

import (
	"github.com/labstack/echo/v4"
)

const AUTH_REVOCATION_LIST_PATH = "/auth-revocation-list"

func (serv *VerifierServer) SetupEchoServer(e *echo.Echo) {
	endpoint := serv.VerifyEndpoint()
	e.GET("/verify", endpoint)
	e.GET("/auth", serv.AuthEndpoint())
	e.GET(AUTH_REVOCATION_LIST_PATH, serv.AuthRevocationListEndpoint())
	e.GET("/revoke", serv.RevokeEndpoint())
	e.GET("/bulk_revoke", serv.RevokeEndpoint())
}
