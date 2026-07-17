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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/norcms/agh-relay-agent/internal/agent"
	"github.com/norcms/agh-relay-agent/internal/agentconfig"
	"github.com/norcms/agh-relay-agent/internal/tlscert"
	"github.com/norcms/agh-relay-agent/nginx"
	"github.com/norcms/agh-relay-agent/selfcheck"
	"github.com/norcms/agh-relay-agent/sysmetrics"
)

var version = "dev"

func main() {
	configPath := flag.String("config", "/etc/agh-relay-agent/agent.yaml", "agent config path")
	showVersion := flag.Bool("version", false, "print version and exit")
	check := flag.Bool("selfcheck", false, "run local checks and exit")
	printConfig := flag.Bool("print-config", false, "print redacted agent config and active nginx includes")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	credentials, err := agentconfig.OpenStore(*configPath)
	if err != nil {
		logger.Error("loading config", "error", err)
		os.Exit(1)
	}
	c := credentials.Config()
	if *printConfig {
		printCurrent(c)
		return
	}
	if *check {
		result := selfcheck.Run(context.Background(), selfcheck.Inputs{LocalAddrs: selfcheck.LocalAddresses(), StreamInclude: c.Nginx.IncludeDir})
		for _, item := range result.Checks {
			fmt.Printf("%s\t%s\t%s\n", strings.ToUpper(item.Status), item.Name, item.Message)
		}
		if result.Critical {
			os.Exit(1)
		}
		return
	}
	manager, err := nginx.NewManager(c.Nginx.IncludeDir, c.Nginx.TestCmd, c.Nginx.ReloadCmd, nginx.ExecRunner{})
	if err != nil {
		logger.Error("initializing nginx", "error", err)
		os.Exit(1)
	}
	preflight := selfcheck.Run(context.Background(), selfcheck.Inputs{LocalAddrs: selfcheck.LocalAddresses(), StreamInclude: c.Nginx.IncludeDir})
	if preflight.Critical {
		for _, item := range preflight.Checks {
			if item.Status == selfcheck.StatusCritical {
				logger.Error("startup selfcheck failed", "check", item.Name, "message", item.Message)
			}
		}
		os.Exit(1)
	}
	nginxVersion, _ := selfcheck.ExecCommand(context.Background(), "nginx", "-v")
	server, err := agent.New(agent.Config{Logger: logger, Credentials: credentials, Version: version, NginxVersion: strings.TrimSpace(nginxVersion), Manager: manager, Metrics: sysmetrics.New(""), Relay: &nginx.RelayCounter{}, IncludeDir: c.Nginx.IncludeDir, StatsInterval: 10 * time.Second})
	if err != nil {
		logger.Error("initializing agent", "error", err)
		os.Exit(1)
	}
	listener, err := net.Listen("tcp", c.Listen)
	if err != nil {
		logger.Error("listening", "error", err)
		os.Exit(1)
	}
	host, _, _ := net.SplitHostPort(listener.Addr().String())
	cert, fingerprint, err := tlscert.LoadOrCreate(filepath.Dir(*configPath), strings.Trim(host, "[]"))
	if err != nil {
		logger.Error("loading TLS identity", "error", err)
		os.Exit(1)
	}
	tlsListener := tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	httpServer := &http.Server{Handler: server.Handler(), ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go server.RunBackground(ctx)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdown)
	}()
	logger.Info("agent listening", "url", "wss://"+listener.Addr().String()+"/control", "cert_sha256", fingerprint)
	if err = httpServer.Serve(tlsListener); err != nil && err != http.ErrServerClosed {
		logger.Error("serving", "error", err)
		os.Exit(1)
	}
}

func printCurrent(c agentconfig.Config) {
	b, err := agentconfig.RedactedYAML(c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(string(b))
	for _, name := range []string{"stream.conf", "http.conf"} {
		path := filepath.Join(c.Nginx.IncludeDir, name)
		data, readErr := os.ReadFile(path)
		fmt.Printf("\n# %s\n", path)
		if readErr != nil {
			fmt.Printf("# unavailable: %v\n", readErr)
		} else {
			fmt.Print(string(data))
		}
	}
}
