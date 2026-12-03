package debug

import (
	"encoding/base64"
	"net/http"
	"strconv"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/signer"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/labstack/echo/v4"
)

func IssueOfflineCredentialEndpoint(gmServ *serv.GMServer[string]) echo.HandlerFunc {
	return func(c echo.Context) error {
		now := utils.Period()
		offlinePeriods := OfflinePeriods
		if value := c.QueryParam("D"); value != "" {
			var err error
			offlinePeriods, err = strconv.ParseInt(value, 10, 64)
			if err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "D must be a non-negative integer")
			}
		}
		if offlinePeriods < 0 || offlinePeriods > now {
			return echo.NewHTTPError(http.StatusBadRequest, "D must be between 0 and the current period")
		}
		period := now - offlinePeriods
		request, state, err := signer.RequestJoin(period, "")
		if err != nil {
			return err
		}
		var req core.JoinRequest[string]
		if err := codec.Unmarshal(request, &req); err != nil {
			return err
		}
		credential, err := gmServ.GM.IssueCredential(req.JoinRequest.UserPublicKey.Number.String(), &req, period)
		if err != nil {
			return err
		}
		raw, err := base64.URLEncoding.DecodeString(credential)
		if err != nil {
			return err
		}
		state, err = signer.SetCredential(raw, period, state)
		if err != nil {
			return err
		}
		c.Response().Header().Set("Cache-Control", "no-store")
		return c.Blob(http.StatusOK, "application/octet-stream", state)
	}
}
