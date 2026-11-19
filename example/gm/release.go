//go:build !debug
// +build !debug

package main

import (
	"context"
	"fmt"
	"log"

	"github.com/akakou/zk-ban-system/core"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/labstack/echo/v4"
)

func authToken() func(t *core.JoinRequest[string]) (string, error) {
	fmt.Println("firebase mode")
	ctx := context.Background()
	svc, err := NewFirebaseAuthService(ctx, "serviceAccount.json")
	if err != nil {
		log.Fatal(err)
	}

	return svc.FirebaseAuth()
}

func setupEchoServer(e *echo.Echo, gmServ *serv.GMServer[string]) {
	gmServ.SetupEchoServer(e)
}
