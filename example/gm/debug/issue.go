package debug

import (
	"encoding/base64"
	"log"
	"net/http"
	"strconv"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/core/signer"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils/codec"
	"github.com/akakou/zk-ban/bench"
	"github.com/labstack/echo/v4"
)

func IssueOfflineCredential(gmServ *serv.GMServer[string], c echo.Context, target bench.Setting, now int64) error {
	metrics, err := CheckBenchmarkList(gmServ, target, now)
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, err.Error())
	}
	period := now - int64(target.D)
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
	c.Response().Header().Set("X-Debug-Replay-E", strconv.FormatFloat(target.E, 'g', -1, 64))
	c.Response().Header().Set("X-Debug-T", strconv.Itoa(metrics.T))
	c.Response().Header().Set("X-Debug-Delta-L", strconv.Itoa(metrics.DeltaL))
	log.Printf("offline credential: E=%g period=%d D=%d T=%d ΔL=%d", target.E, now, target.D, metrics.T, metrics.DeltaL)
	return c.Blob(http.StatusOK, "application/octet-stream", state)
}
