// Command mock-node runs the M4a WSS test node.  It never reads, renders, or
// reloads nginx configuration.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/norcms/agh-relay-agent/internal/mocknode"
)

const version = "v0.1.0-mock"

func main() {
	listen := flag.String("listen", "127.0.0.1:18443", "WSS listen address")
	token := flag.String("token", "", "node bearer token (required)")
	statsInterval := flag.Duration("stats-interval", 10*time.Second, "fake stats interval")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)

		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *token == "" {
		logger.Error("--token is required")
		os.Exit(2)
	}

	server, err := mocknode.New(mocknode.Config{
		Logger:        logger,
		Token:         *token,
		AgentVersion:  version,
		StatsInterval: *statsInterval,
	})
	if err != nil {
		logger.Error("initializing mock node", "error", err)
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Error("listening", "error", err)
		os.Exit(1)
	}

	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		logger.Error("parsing listen address", "error", err)
		os.Exit(1)
	}
	cert, fingerprint, err := mocknode.SelfSignedCertificate(strings.Trim(host, "[]"))
	if err != nil {
		logger.Error("generating development certificate", "error", err)
		os.Exit(1)
	}

	tlsListener := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	httpServer := &http.Server{
		Handler:           server.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	logger.Info(
		"mock node listening",
		"url", "wss://"+listener.Addr().String()+"/control",
		"cert_sha256", fingerprint,
	)
	err = httpServer.Serve(tlsListener)
	if err != nil && err != http.ErrServerClosed {
		logger.Error("serving", "error", err)
		os.Exit(1)
	}
}
