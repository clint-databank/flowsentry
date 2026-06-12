package policy

import (
	"fmt"
	"net/netip"
)

type SafetyConfig struct {
	MaxConcurrentBlackholes int
	ActiveBlackholes        int
	InfrastructurePrefixes  []netip.Prefix
}

func ValidateRTBH(target netip.Prefix, cfg SafetyConfig) error {
	if target.Addr().Is4() && target.Bits() != 32 {
		return fmt.Errorf("refuse rtbh wider than /32: %s", target)
	}
	if target.Addr().Is6() && target.Bits() != 128 {
		return fmt.Errorf("refuse rtbh wider than /128: %s", target)
	}
	if cfg.MaxConcurrentBlackholes > 0 && cfg.ActiveBlackholes >= cfg.MaxConcurrentBlackholes {
		return fmt.Errorf("refuse rtbh: max_concurrent reached")
	}
	for _, prefix := range cfg.InfrastructurePrefixes {
		if prefix.Contains(target.Addr()) {
			return fmt.Errorf("refuse rtbh: target matches infrastructure prefix %s", prefix)
		}
	}
	return nil
}
