package ch

import (
	"context"
	"database/sql"
	"fmt"

	_ "github.com/ClickHouse/clickhouse-go/v2"
)

type Probe struct {
	dsn string
}

func NewProbe(dsn string) Probe {
	return Probe{dsn: dsn}
}

func (p Probe) Name() string {
	return "clickhouse"
}

func (p Probe) Ping(ctx context.Context) error {
	db, err := sql.Open("clickhouse", p.dsn)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() {
		_ = db.Close()
	}()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("ping: %w", err)
	}
	return nil
}
