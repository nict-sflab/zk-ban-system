//go:build debug
// +build debug

package main

import (
	"context"
	"fmt"
	"log"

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
	go func() {
		if err := debug.RunRevocationDaemon(context.Background(), gmServ, "debug/sample.csv"); err != nil {
			log.Fatal(err)
		}
	}()
}
