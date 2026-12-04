//go:build debug
// +build debug

package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"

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
	service := os.Getenv("GM_DEBUG_SERVICE")
	if service == "" {
		service = "twitch"
	}
	expansion := 6.51
	if value := os.Getenv("GM_DEBUG_E"); value != "" {
		var err error
		expansion, err = strconv.ParseFloat(value, 64)
		if err != nil {
			log.Fatal(err)
		}
	}
	benchmark := &debug.Benchmark{GM: gmServ, Service: service, Expansion: expansion}
	if err := benchmark.Refresh(utils.Period()); err != nil {
		log.Fatal(err)
	}
	e.Use(benchmark.Middleware)
	e.POST("/debug/issue-credential", benchmark.Issue)
	e.GET("/debug/history", benchmark.Snapshot)
	e.GET("/debug/benchmark", benchmark.Snapshot)
	go func() {
		if err := benchmark.Run(context.Background()); err != nil {
			log.Fatal(err)
		}
	}()
}
