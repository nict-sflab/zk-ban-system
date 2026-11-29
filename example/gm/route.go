package main

import (
	"fmt"
	"net/http"
	"strconv"

	corecore "github.com/akakou/zk-ban-system/core"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

func RevokeEndpoint[T any](gmServ *serv.GMServer[T]) func(c echo.Context) error {
	return func(c echo.Context) error {
		revoked := c.QueryParam("signature")
		signPeriod := c.QueryParam("period")

		var signature corecore.Signature
		err := codec.UnmarshalBase64(revoked, &signature)
		if err != nil {
			return err
		}

		if err := signature.ValidateNym(); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}

		p, err := strconv.Atoi(signPeriod)
		if err != nil {
			return err
		}

		revokePeriod := utils.Period()
		fmt.Printf("revoked: sign period is %v, and revoked period is %v", signPeriod, revokePeriod)

		gmServ.GM.DB.Client.Revocation.Create().
			SetNym(signature.Signature.Commit.Nym.Bytes()).
			SetRevokedPeriod(int(revokePeriod)).
			SetSignedPeriod(p).
			SaveX(*gmServ.GM.DB.Ctx)

		auth, err := gmServ.GM.PrecomputesForToday(revokePeriod, true)
		if err != nil {
			return err
		}

		buf, err := codec.Marshal(auth)
		if err != nil {
			return err
		}
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(200, "application/octet-stream", buf)
	}
}
