package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/AzizGharbi07/secgate/internal/demoapi"
)

func main() {
	addr := os.Getenv("DEMO_API_ADDR")
	if addr == "" {
		addr = ":8088"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           demoapi.NewHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	slog.Info("starting intentionally vulnerable demo API", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("demo API stopped", "error", err)
		os.Exit(1)
	}
}
