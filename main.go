// Command gosm is the CLI entry point for the Go Security Scanner minimal core.
//
// Usage:
//
//	gosm version
//	gosm scan -t <targets> [-p ports] [-c concurrency] [-m modules]
//	gosm fingerprint -t <url>
//	gosm poc -t <url> -r <poc-dir>
//
// targets: comma-separated IPs, CIDRs, ranges, or hostnames.
// ports:   comma-separated, e.g. "22,80,443,1000-2000".
// modules: comma-separated subset of registered modules.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gosm/lib/controller"
	"gosm/lib/core"
	"gosm/lib/modules/vuln_web"
	"gosm/lib/plugins"
	"gosm/lib/utils"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Printf("gosm %s\n", version)
	case "scan":
		cmdScan()
	case "fingerprint":
		cmdFingerprint()
	case "poc":
		cmdPOC()
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `gosm — minimal security scanner core

Usage:
  gosm version
  gosm scan -t <targets> [-p ports] [-c concurrency] [-m modules] [--timeout 5s]
  gosm fingerprint -t <url>
  gosm poc -t <url> -r <poc-dir>

Flags:
  -t  targets      comma-separated IPs/CIDRs/ranges/hostnames (or URLs for fingerprint/poc)
  -p  ports        comma-separated ports (default: common ports)
  -c  concurrency  worker count (default 16)
  -m  modules      comma-separated module names to enable (default: all)
  -r  poc-dir      directory of YAML POC files
      --timeout    per-unit timeout (default 5s)
      --json       emit results as JSON instead of plain text

Only scan systems you own or are authorized to test.`)
}

func newLogger() *utils.Logger {
	return utils.NewLogger(utils.LevelInfo, func(s string) {
		fmt.Fprintln(os.Stderr, s)
	})
}

func cmdScan() {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	targets := fs.String("t", "", "targets")
	ports := fs.String("p", "", "ports")
	conc := fs.Int("c", 16, "concurrency")
	mods := fs.String("m", "", "modules")
	timeout := fs.Duration("timeout", 5*time.Second, "per-unit timeout")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(os.Args[2:])

	if *targets == "" {
		fmt.Fprintln(os.Stderr, "scan: -t is required")
		os.Exit(2)
	}

	log := newLogger()
	tgts, err := utils.ParseTargets(splitCSV(*targets))
	if err != nil {
		fmt.Fprintf(os.Stderr, "bad targets: %v\n", err)
		os.Exit(2)
	}
	var portList []int
	if *ports != "" {
		portList, err = utils.ParsePorts(*ports)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bad ports: %v\n", err)
			os.Exit(2)
		}
	}

	fps, _ := loadHTTPFingerprints()
	opts := controller.ScanOptions{
		Targets:          tgts,
		Ports:            portList,
		Concurrency:      *conc,
		Timeout:          *timeout,
		Modules:          splitCSV(*mods),
		HTTPFingerprints: toVulnWebFingerprints(fps),
	}
	sc := controller.NewScanController(log, opts)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	task, err := sc.RunScan(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		os.Exit(1)
	}
	printTaskResult(task, *asJSON)
}

func cmdFingerprint() {
	fs := flag.NewFlagSet("fingerprint", flag.ExitOnError)
	targets := fs.String("t", "", "target URL(s)")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(os.Args[2:])

	if *targets == "" {
		fmt.Fprintln(os.Stderr, "fingerprint: -t is required")
		os.Exit(2)
	}
	log := newLogger()
	fps, err := loadHTTPFingerprints()
	if err != nil {
		fmt.Fprintf(os.Stderr, "load fingerprints: %v\n", err)
		os.Exit(1)
	}
	opts := controller.ScanOptions{
		Targets:          splitCSV(*targets),
		Timeout:          *timeout,
		Modules:          []string{"http-fingerprint"},
		HTTPFingerprints: toVulnWebFingerprints(fps),
	}
	sc := controller.NewScanController(log, opts)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	task, err := sc.RunScan(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fingerprint failed: %v\n", err)
		os.Exit(1)
	}
	printTaskResult(task, *asJSON)
}

func cmdPOC() {
	fs := flag.NewFlagSet("poc", flag.ExitOnError)
	targets := fs.String("t", "", "target URL(s)")
	pocDir := fs.String("r", "poc/yaml", "POC directory")
	timeout := fs.Duration("timeout", 10*time.Second, "per-request timeout")
	asJSON := fs.Bool("json", false, "emit JSON")
	_ = fs.Parse(os.Args[2:])

	if *targets == "" {
		fmt.Fprintln(os.Stderr, "poc: -t is required")
		os.Exit(2)
	}
	log := newLogger()
	pocs, err := plugins.LoadYAMLPOCs(*pocDir, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load pocs: %v\n", err)
		os.Exit(1)
	}
	if len(pocs) == 0 {
		fmt.Fprintf(os.Stderr, "no POC files found in %s\n", *pocDir)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "loaded %d POC(s) from %s\n", len(pocs), *pocDir)

	opts := controller.ScanOptions{
		Targets: splitCSV(*targets),
		Timeout: *timeout,
		Modules: []string{"yaml-poc"},
		POCs:    pocs,
	}
	sc := controller.NewScanController(log, opts)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	task, err := sc.RunScan(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "poc scan failed: %v\n", err)
		os.Exit(1)
	}
	printTaskResult(task, *asJSON)
}

// toVulnWebFingerprints converts the embed.go-loaded HTTPFingerprint slice
// (package main) into the vuln_web.FingerprintRule type the module expects.
// The two structs are intentionally identical in shape but live in
// different packages to avoid an import cycle (main -> vuln_web -> core
// is fine; vuln_web cannot import main).
func toVulnWebFingerprints(in []HTTPFingerprint) []vuln_web.FingerprintRule {
	out := make([]vuln_web.FingerprintRule, 0, len(in))
	for _, f := range in {
		out = append(out, vuln_web.FingerprintRule{
			Name:         f.Name,
			Category:     f.Category,
			HeaderMatch:  f.HeaderMatch,
			BodyRegex:    f.BodyRegex,
			VersionRegex: f.VersionRegex,
			Confidence:   f.Confidence,
		})
	}
	return out
}

// printTaskResult writes assets + vulnerabilities to stdout, as JSON or text.
func printTaskResult(t *core.Task, asJSON bool) {
	if asJSON {
		out := struct {
			TaskID  string             `json:"task_id"`
			Status  core.TaskStatus    `json:"status"`
			Stats   core.Stats         `json:"stats"`
			Assets  []core.Asset       `json:"assets"`
			Vulns   []core.Vulnerability `json:"vulnerabilities"`
		}{
			TaskID: t.ID,
			Status: t.Status,
			Stats:  t.Result.Stats(),
			Assets: t.Result.Assets,
			Vulns:  t.Result.Vulnerabilities,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return
	}

	fmt.Printf("Task %s — status=%s progress=%.0f%%\n", t.ID, t.Status, t.Progress*100)
	stats := t.Result.Stats()
	fmt.Printf("  assets: %d   vulnerabilities: %d\n", stats.TotalAssets, stats.TotalVulns)
	if len(stats.BySeverity) > 0 {
		fmt.Printf("  by severity: ")
		for _, sev := range []core.Severity{core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo} {
			if n := stats.BySeverity[sev]; n > 0 {
				fmt.Printf("%s=%d ", sev, n)
			}
		}
		fmt.Println()
	}

	if len(t.Result.Assets) > 0 {
		fmt.Println("\nAssets:")
		for _, a := range t.Result.Assets {
			line := fmt.Sprintf("  - %s", a.Host)
			if a.Port != 0 {
				line += fmt.Sprintf(":%d", a.Port)
			}
			if a.Service != "" {
				line += fmt.Sprintf(" [%s]", a.Service)
			}
			if a.WebTech != "" {
				line += fmt.Sprintf(" {%s}", a.WebTech)
			}
			if a.Banner != "" {
				line += fmt.Sprintf(" banner=%s", a.Banner)
			}
			fmt.Println(line)
		}
	}

	if len(t.Result.Vulnerabilities) > 0 {
		fmt.Println("\nVulnerabilities:")
		for _, v := range t.Result.Vulnerabilities {
			fmt.Printf("  - [%s] %s (%s)\n", strings.ToUpper(string(v.Severity)), v.Name, v.ID)
			if v.URL != "" {
				fmt.Printf("      URL: %s %s\n", v.Method, v.URL)
			}
			if v.Evidence != "" {
				fmt.Printf("      evidence: %s\n", v.Evidence)
			}
			if v.Reference != "" {
				fmt.Printf("      ref: %s\n", v.Reference)
			}
		}
	}
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
