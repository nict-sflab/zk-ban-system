package gm

import (
	"strconv"

	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/witness"
	"github.com/labstack/echo/v4"
)

func (serv *GMServer[T]) RevocationList() func(c echo.Context) error {
	return func(c echo.Context) error {
		period := utils.Period()
		beforeQueryParam := c.QueryParam("before")
		var rl *witness.RevocationList
		var err error
		if beforeQueryParam == "" {
			rl, err = serv.GM.QueryRL(period-1, period+1, period)
		} else {
			before, parseErr := strconv.ParseInt(beforeQueryParam, 10, 64)
			if parseErr != nil {
				return parseErr
			}
			rl, err = serv.GM.QueryUpdateRL(before, period)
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
