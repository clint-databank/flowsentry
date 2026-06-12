package runtime

import (
	"context"
	"database/sql"
	"net/netip"
	"sync"
	"time"
)

type PrefixCache struct {
	db       *sql.DB
	mu       sync.RWMutex
	prefixes []customerPrefix
}

type customerPrefix struct {
	prefix       netip.Prefix
	customerID   uint32
	resellerID   uint32
	isInfra      bool
	description  string
	lastLoadedAt time.Time
}

func NewPrefixCache(db *sql.DB) *PrefixCache {
	return &PrefixCache{db: db}
}

func (c *PrefixCache) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if err := c.Reload(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			_ = c.Reload(ctx)
		}
	}
}

func (c *PrefixCache) Reload(ctx context.Context) error {
	rows, err := c.db.QueryContext(ctx, `
		SELECT p.cidr::text, p.customer_id, COALESCE(c.reseller_id, 0), p.is_infrastructure, COALESCE(p.description, '')
		FROM prefixes p
		LEFT JOIN customers c ON c.id = p.customer_id
		ORDER BY masklen(p.cidr) DESC`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var prefixes []customerPrefix
	for rows.Next() {
		var cidr, description string
		var customerID, resellerID uint32
		var infra bool
		if err := rows.Scan(&cidr, &customerID, &resellerID, &infra, &description); err != nil {
			return err
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		prefixes = append(prefixes, customerPrefix{
			prefix: prefix, customerID: customerID, resellerID: resellerID,
			isInfra: infra, description: description, lastLoadedAt: time.Now(),
		})
	}
	c.mu.Lock()
	c.prefixes = prefixes
	c.mu.Unlock()
	return rows.Err()
}

func (c *PrefixCache) Match(addr netip.Addr) (customerID uint32, resellerID uint32, infrastructure bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, prefix := range c.prefixes {
		if prefix.prefix.Contains(addr) {
			return prefix.customerID, prefix.resellerID, prefix.isInfra
		}
	}
	return 0, 0, false
}

func (c *PrefixCache) InfrastructurePrefixes() []netip.Prefix {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]netip.Prefix, 0)
	for _, prefix := range c.prefixes {
		if prefix.isInfra {
			out = append(out, prefix.prefix)
		}
	}
	return out
}
