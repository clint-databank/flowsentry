package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/ClickHouse/clickhouse-go/v2"
	"github.com/flowsentry/flowsentry/internal/api"
	"github.com/flowsentry/flowsentry/internal/config"
	"github.com/flowsentry/flowsentry/internal/obs"
	"github.com/flowsentry/flowsentry/internal/runtime"
	"github.com/flowsentry/flowsentry/internal/store/ch"
	"github.com/flowsentry/flowsentry/internal/store/pg"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "config.yaml", "path to config file")
	flag.Parse()

	cfg, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}

	log := obs.NewLogger(cfg.Log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, cfg, log); err != nil {
		log.Fatal().Err(err).Msg("flowsentryd stopped")
	}
}

func run(ctx context.Context, cfg config.Config, log zerolog.Logger) error {
	pgProbe := pg.NewProbe(cfg.Postgres.DSN)
	chProbe := ch.NewProbe(cfg.ClickHouse.DSN)
	postgres, err := sql.Open("pgx", cfg.Postgres.DSN)
	if err != nil {
		return err
	}
	defer func() { _ = postgres.Close() }()
	clickhouse, err := sql.Open("clickhouse", cfg.ClickHouse.DSN)
	if err != nil {
		return err
	}
	defer func() { _ = clickhouse.Close() }()

	prefixes := runtime.NewPrefixCache(postgres)
	flowWriter := runtime.NewFlowWriter(clickhouse, postgres, prefixes)
	collector := runtime.NewCollector(cfg.Ingest, flowWriter, log)
	detector := runtime.NewDetector(cfg, postgres, clickhouse, prefixes, log)
	deviceStatus := runtime.NewDeviceStatusPoller(postgres, log)
	internal := obs.NewInternalServer(cfg.API.InternalListen, pgProbe, chProbe, cfg.Mitigate.Enabled)
	publicAPI := api.NewServer(cfg.API.Listen, cfg.Postgres.DSN, cfg.ClickHouse.DSN, []byte(cfg.API.JWTSecret), cfg.API.SessionTTL, cfg.Mitigate)

	group, ctx := errgroup.WithContext(ctx)
	group.Go(func() error {
		log.Info().Dur("interval", cfg.Enrich.PrefixReloadInterval).Msg("prefix cache started")
		return prefixes.Run(ctx, cfg.Enrich.PrefixReloadInterval)
	})
	group.Go(func() error {
		return collector.Run(ctx)
	})
	group.Go(func() error {
		log.Info().Dur("interval", cfg.Detect.EvalInterval).Msg("detector started")
		return detector.Run(ctx)
	})
	group.Go(func() error {
		log.Info().Dur("interval", cfg.SNMP.CounterInterval).Msg("device status poller started")
		return deviceStatus.Run(ctx, cfg.SNMP.CounterInterval)
	})
	group.Go(func() error {
		log.Info().Str("listen", cfg.API.Listen).Msg("api server started")
		return publicAPI.ListenAndServe(ctx)
	})
	group.Go(func() error {
		log.Info().Str("listen", cfg.API.InternalListen).Msg("internal server started")
		return internal.ListenAndServe(ctx)
	})
	group.Go(func() error {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := publicAPI.Shutdown(shutdownCtx); err != nil {
			return err
		}
		return internal.Shutdown(shutdownCtx)
	})

	log.Info().
		Str("api", cfg.API.Listen).
		Str("internal", cfg.API.InternalListen).
		Bool("mitigate_enabled", cfg.Mitigate.Enabled).
		Bool("mitigate_dry_run", cfg.Mitigate.DryRun).
		Msg("started")

	err = group.Wait()
	if errors.Is(err, context.Canceled) || errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
