//go:build debug
// +build debug

package main

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/akakou/zk-ban-system/core"
	"github.com/akakou/zk-ban-system/example/gm/debug"
	serv "github.com/akakou/zk-ban-system/serv/gm"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/labstack/echo/v4"
)

func authToken() func(t *core.JoinRequest[string]) (string, error) {
	fmt.Println("all ok mode")
	return debug.AllOKAuth
}

func setupEchoServer(e *echo.Echo, gmServ *serv.GMServer[string]) {
	gmServ.SetupEchoServer(e)
	period := utils.Period()
	file, err := os.Open("debug/sample.csv")
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()
	if err := debug.RevokeHistoryFromCSV(gmServ, file, period); err != nil {
		log.Fatal(err)
	}
	log.Printf("CSV revocation history ready for %d offline periods", debug.OfflinePeriods)
	e.POST("/debug/issue-credential", debug.IssueOfflineCredentialEndpoint(gmServ))
	go func() {
		if err := debug.RunRevocationDaemon(context.Background(), gmServ, "debug/sample.csv", period+1); err != nil {
			log.Fatal(err)
		}
	}()
}
