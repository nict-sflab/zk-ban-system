//go:build debug
// +build debug

package main

import (
	"fmt"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/example/gm/debug"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/labstack/echo/v4"
)

func authToken() func(t *core.JoinRequest[string]) (string, error) {
	fmt.Println("all ok mode")
	return debug.AllOKAuth
}

func setupEchoServer(e *echo.Echo, gmServ *serv.GMServer[string]) {
	gmServ.SetupEchoServer(e)
	e.GET("/bulk_revoke", debug.BulkRevokeEndpoint(gmServ))
}
