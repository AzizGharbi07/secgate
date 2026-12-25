package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/AzizGharbi07/secgate/internal/dashboard"
	"github.com/AzizGharbi07/secgate/internal/storage"
)

func runServe(args []string, _ io.Writer, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "secgate.db", "Path to SQLite database populated by secgate scan --db")
	addr := fs.String("addr", ":8090", "HTTP listen address")
	logFormat := fs.String("log-format", "json", "Log format: text or json")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}

	logger := NewLogger(*logFormat, stderr)
	ctx := context.Background()

	ro, err := storage.OpenReadOnly(ctx, *dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open read-only sqlite failed: %v\n", err)
		return ExitError
	}
	defer func() { _ = ro.Close() }()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           dashboard.NewServer(ro, logger).Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	logger.Info("starting secgate dashboard server", "addr", *addr, "db", *dbPath, "mode", "read-only")
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		_, _ = fmt.Fprintf(stderr, "serve failed: %v\n", err)
		return ExitError
	}
	return ExitOK
}
