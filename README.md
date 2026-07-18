# GOSM — Go Security Scanner (working core)

This repository contains a **minimal but actually-runnable** core of the GOSM security scanner.
It is **not** the full 250K-line spec; it is a small, honest foundation you can build on.

## What is actually implemented

| Area | Status | Notes |
|---|---|---|
| TCP connect port scanner | ✅ working | concurrency-limited, banner grab |
| Host discovery (TCP ping) | ✅ working | ICMP needs raw sockets / root — TCP probe used instead |
| Service fingerprint (banner) | ✅ working | banner + common port mapping |
| HTTP fingerprint | ✅ working | header/server/Powered-By matching against embedded JSON |
| YAML POC executor | ✅ working | Nuclei-style `http` + `matchers` (status, word, regex) |
| In-memory logger | ✅ working | session-scoped, optional JSON export |
| Task / result / engine / scheduler | ✅ skeleton | typed, wired, but minimal policy |
| Scan templates (JSON) | ✅ minimal | `quick_scan.json` example |
| CLI entry (`main.go`) | ✅ working | `scan`, `fingerprint`, `poc`, `version` subcommands |

## What is deliberately NOT implemented

- **No "traceless / zero-local-log anti-forensic" behavior.** Legitimate security tools keep audit logs.
  This build uses in-memory session logs with optional explicit export. It does not erase traces.
- **No WAF bypass / payload mutation / HTTP smuggling / traffic fragmentation.** Dual-use offensive
  techniques are out of scope for this foundation.
- **No brute-force modules** (SSH/FTP/SMB/RDP/web login).
- **No Burp Suite integration, no passive proxy listener, no tunneling.**
- **No Electron/Vue3 UI.** CLI only. The `ui/` directory from the spec is not present.
- **No 5000-POC library.** A single sample POC ships under `poc/yaml/`.
- **No compliance baseline engine, no container/K8s scanning, no database checks.**

## Build & run

```bash
go build -o gosm .
./gosm version
./gosm scan -t 127.0.0.1 -p 22,80,443,8080
./gosm fingerprint -t http://localhost:8080
./gosm poc -t http://localhost:8080 -r poc/yaml/
```

## Layout

```
main.go                      CLI entry
lib/core/        engine, scheduler, task, result, worker
lib/utils/       net, http, logger (in-memory)
lib/config/      config defaults
lib/modules/discovery/   host, port, service fingerprint
lib/modules/vuln_web/    HTTP fingerprint
lib/plugins/     YAML POC executor
lib/controller/  scan controller
data/            embedded fingerprints + UA list
poc/yaml/        sample POC rules
scan_templates/  scan template JSON
```

## Legal / ethical

Use only against systems you own or have **written authorization** to test.
Unauthorized scanning of third-party systems is illegal in most jurisdictions.
The absence of anti-forensic features in this build is intentional: keeping an
audit trail protects the operator and is required by every major compliance
framework (等保 2.0, PCI-DSS, SOC 2, ISO 27001).
