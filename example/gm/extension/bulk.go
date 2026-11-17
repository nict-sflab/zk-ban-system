package extension

import (
	"net/http"
	"strconv"

	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	zkbancore "github.com/akakou/zk-ban/core"
	"github.com/akakou/zk-ban/primitives"
	"github.com/labstack/echo/v4"
)

func BulkRevokeEndpoint[T any](gmServ *serv.GMServer[T]) func(c echo.Context) error {
	return func(c echo.Context) error {
		revokePeriod := int(utils.Period())
		periods, err := strconv.Atoi(c.QueryParam("T"))
		if err != nil || periods < 1 || periods > min(zkbancore.MaxPeriod, revokePeriod) {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid T")
		}
		count, err := strconv.Atoi(c.QueryParam("deltaL"))
		if err != nil || count < 0 {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid deltaL")
		}
		for i := range periods {
			nymCount := count / periods
			if i < count%periods {
				nymCount++
			}
			for range nymCount {
				_, err := gmServ.GM.DB.Client.Revocation.Create().
					SetNym(primitives.RandBigInt().Bytes()).
					SetRevokedPeriod(revokePeriod).
					SetSignedPeriod(revokePeriod - periods + i).
					Save(*gmServ.GM.DB.Ctx)
				if err != nil {
					return err
				}
			}
		}
		auth, err := gmServ.GM.PrecomputesForToday(int64(revokePeriod), true)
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
