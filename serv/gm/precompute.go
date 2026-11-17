package gm

import (
	"fmt"
	"time"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

var PeriodRange = int64(365 * 2)
var TimeGranularity = int64(10)

func (serv *GMServer[T]) AuthPrecomputesEndpoint() func(c echo.Context) error {
	return func(c echo.Context) error {
		auth, err := serv.GM.PrecomputesForToday(utils.Period(), false)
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

func (serv *GMServer[T]) RunKeyPrecomputeDaemon() {
	waitTime := utils.PeriodUnit / time.Duration(TimeGranularity)
	last := int64(0)

	for {
		fmt.Println("period: ", utils.Period())
		time.Sleep(waitTime)
		period := utils.Period()
		if last >= period {
			continue
		}

		fmt.Printf("precomputes key ...")

		last = period
		nextPeriod := period + 1

		serv.GM.PreparedSnarkVerifiers = make(map[core.KeyIndex]*gm.PreparedUpdateSnarkVerifier)
		err := serv.GM.ReadyUpdateVerifyKeys(PeriodRange, nextPeriod)
		if err != nil {
			fmt.Printf("Failed to run key precompute daemon: %v\n", err)
		}

		fmt.Printf("done\n")

	}
}
