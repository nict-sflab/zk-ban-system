package gm

import (
	"net/http"
	"strconv"

	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/witness"
	"github.com/labstack/echo/v4"
)

func (serv *GMServer[T]) RevocationList() func(c echo.Context) error {
	return func(c echo.Context) error {
		period := utils.Period()
		var rl *witness.RevocationList
		var err error
		switch c.QueryParam("mode") {
		case "switch":
			rl, err = serv.GM.QueryRL(period-1, period, period)
		case "auth":
			rl, err = serv.GM.QueryRL(period, period+1, period)
		case "update":
			before, parseErr := strconv.ParseInt(c.QueryParam("before"), 10, 64)
			if parseErr != nil {
				return parseErr
			}
			rl, err = serv.GM.QueryUpdateRL(before, period)
		default:
			return echo.NewHTTPError(http.StatusBadRequest, "mode must be switch, update or auth")
		}
		if err != nil {
			return err
		}
		buf, err := codec.MarshalRevocationList(rl)
		if err != nil {
			return err
		}
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(200, "application/octet-stream", buf)
	}
}
