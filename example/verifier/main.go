package main

import (
	"context"
	"log"
	"time"

	signer "github.com/akakou/zk-ban-system/client/signer"
	core "github.com/akakou/zk-ban-system/core/verifier"
	gmserv "github.com/akakou/zk-ban-system/serv/gm"
	serv "github.com/akakou/zk-ban-system/serv/verifier"
	"github.com/akakou/zk-ban-system/utils"
	"github.com/akakou/zk-ban/dump"
	"github.com/akakou/zk-ban/load"
	zkbanw "github.com/akakou/zk-ban/witness"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func main() {
	utils.PeriodUnit = 120000000000

	dump.KeyPath = "../../dump/"
	gpkBuf, err := signer.FetchGroupPublicKey("http://localhost:8080/group-public-key")
	if err != nil {
		log.Fatal(err)
	}

	gpk, err := zkbanw.GroupPublicKeyFromBytes(gpkBuf)
	if err != nil {
		log.Fatal(err)
	}

	verifierKey, err := load.LoadBasicGroupManagerKey("sign")
	if err != nil {
		log.Fatal(err)
	}

	verifierServ := serv.NewVerifierServer(
		&core.Verifier{
			GroupPublicKey: gpk,
			VerifyingKey:   verifierKey,
		},
		"http://localhost:8080"+gmserv.AUTH_PRECOMPUTES_PATH,
	)

	e := echo.New()

	e.Static("/", "./static")
	e.Static("/admin", "../gm/static")

	verifierServ.SetupEchoServer(e)
	go verifierServ.RunPrecomputeDaemon(context.Background(), 10*time.Second)
	e.Debug = true
	e.Use(middleware.Logger())
	e.Start(":8000")
}
