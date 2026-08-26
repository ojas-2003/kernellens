//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Config represents the JSON configuration file format.
// Every field is a pointer so we can distinguish "not set" (nil) from
// "set to zero value". CLI flags always override config file values.
type Config struct {
	Format        *string `json:"format"`
	Metrics       *string `json:"metrics"`
	PID           *uint   `json:"pid"`
	Syscall       *string `json:"syscall"`
	Comm          *string `json:"comm"`
	Baseline      *string `json:"baseline"`
	SeccompOut    *string `json:"seccomp_out"`
	AlertsOnly   *bool   `json:"alerts_only"`
	SampleRate   *uint   `json:"sample_rate"`
	StatsInterval *string `json:"stats_interval"`
}

// LoadConfig reads and parses a JSON config file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &cfg, nil
}

// applyConfig sets flag values from the config file, but only for fields
// that weren't explicitly set on the command line. The rule: CLI flags
// always win over config file values.
func applyConfig(cfg *Config,
	format, metricsAddr *string,
	filterPID *uint, filterSyscalls, filterComm *string,
	baselineDur *time.Duration, seccompOut *string,
	alertsOnly *bool, sampleRate *uint, statsInterval *time.Duration,
) {
	// Only apply config values when the CLI flag is at its default (zero value).
	// This means CLI flags override config file values.
	if cfg.Format != nil && *format == "text" {
		*format = *cfg.Format
	}
	if cfg.Metrics != nil && *metricsAddr == "" {
		*metricsAddr = *cfg.Metrics
	}
	if cfg.PID != nil && *filterPID == 0 {
		*filterPID = *cfg.PID
	}
	if cfg.Syscall != nil && *filterSyscalls == "" {
		*filterSyscalls = *cfg.Syscall
	}
	if cfg.Comm != nil && *filterComm == "" {
		*filterComm = *cfg.Comm
	}
	if cfg.Baseline != nil && *baselineDur == 0 {
		if d, err := time.ParseDuration(*cfg.Baseline); err == nil {
			*baselineDur = d
		}
	}
	if cfg.SeccompOut != nil && *seccompOut == "" {
		*seccompOut = *cfg.SeccompOut
	}
	if cfg.AlertsOnly != nil && !*alertsOnly {
		*alertsOnly = *cfg.AlertsOnly
	}
	if cfg.SampleRate != nil && *sampleRate == 0 {
		*sampleRate = *cfg.SampleRate
	}
	if cfg.StatsInterval != nil && *statsInterval == 0 {
		if d, err := time.ParseDuration(*cfg.StatsInterval); err == nil {
			*statsInterval = d
		}
	}
}
