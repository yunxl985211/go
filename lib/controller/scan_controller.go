// Package controller wires modules into the engine and exposes a simple
// RunScan entry point used by main.go.
package controller

import (
	"context"
	"time"

	"gosm/lib/config"
	"gosm/lib/core"
	"gosm/lib/modules/discovery"
	"gosm/lib/modules/vuln_web"
	"gosm/lib/plugins"
	"gosm/lib/utils"
)

// ScanOptions is what main.go builds from CLI flags.
type ScanOptions struct {
	Targets    []string
	Ports      []int
	Concurrency int
	Timeout    time.Duration
	Modules    []string // empty = all
	HTTPFingerprints []vuln_web.FingerprintRule
	POCs       []*plugins.YAMLPOC
	UserAgent  string
}

// ScanController owns the engine and module wiring.
type ScanController struct {
	engine *core.Engine
	log    *utils.Logger
}

// NewScanController builds a controller with the standard module set
// registered. Modules with no injected data (port-scan, host-discovery,
// service-fingerprint) always register; http-fingerprint and yaml-poc
// register only if their data was supplied.
func NewScanController(log *utils.Logger, opts ScanOptions) *ScanController {
	e := core.NewEngine(log)
	httpClient := utils.NewHTTPClient(opts.Timeout, opts.UserAgent)

	e.Register(discovery.NewHostDiscoveryModule(nil))
	e.Register(discovery.NewPortScanModule(opts.Ports))
	e.Register(discovery.NewServiceFingerprintModule())

	if len(opts.HTTPFingerprints) > 0 {
		e.Register(vuln_web.NewHTTPFingerprintModule(opts.HTTPFingerprints, httpClient))
	}
	if len(opts.POCs) > 0 {
		e.Register(plugins.NewYAMLRuleModule(opts.POCs, httpClient))
	}

	return &ScanController{engine: e, log: log}
}

// RunScan builds a Task from options, runs it through the engine, and
// returns the completed Task (with results populated).
func (c *ScanController) RunScan(ctx context.Context, opts ScanOptions) (*core.Task, error) {
	conc := opts.Concurrency
	if conc <= 0 {
		conc = config.DefaultConcurrency
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}

	task := core.NewTask(c.engine.NextTaskID(), "cli-scan", opts.Targets, core.ScanConfig{
		Concurrency: conc,
		Timeout:     timeout,
		Retries:     config.DefaultRetries,
		Ports:       opts.Ports,
		Modules:     opts.Modules,
	})

	if err := c.engine.RunTask(ctx, task); err != nil {
		return task, err
	}
	return task, nil
}

// Modules returns the names of registered modules (for `version` / help).
func (c *ScanController) Modules() []string { return c.engine.Modules() }
