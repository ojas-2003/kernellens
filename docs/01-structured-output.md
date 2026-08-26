# Production Readiness #1: Structured Output & Export Backends

## Problem

The original `syscallsnoop` tool printed raw log lines to stdout via `log.Printf`:

```
2026/08/05 01:18:38 pid=15383  syscall=20  comm=kernellens
```

This is fine for a demo but fails in production for three reasons:
1. **Not machine-parseable** — log aggregators (Fluentd, Logstash, Datadog) can't extract structured fields without custom regex parsers.
2. **No metrics** — you can't graph syscall rates, set alerts, or build dashboards. You'd need to parse logs and count things yourself.
3. **Mixed streams** — operational messages ("starting up", "error loading") are interleaved with event data, breaking pipes like `tool | jq`.

## Solution

Three changes were made:

### 1. Formatter Interface (`formatter.go`)

A `Formatter` interface decouples the event loop from output rendering:

```go
// formatter.go

type Formatter interface {
    Format(event Event) string
}
```

Two implementations:
- **`TextFormatter`** — human-readable, aligned columns with timestamps
- **`JSONFormatter`** — one JSON object per line (JSONL/NDJSON format)

The `Event` struct is a clean user-space type, separated from the kernel-generated `bpfEvent`:

```go
type Event struct {
    Timestamp   time.Time `json:"timestamp"`
    PID         uint32    `json:"pid"`
    SyscallID   int32     `json:"syscall_id"`
    SyscallName string    `json:"syscall_name"`
    Comm        string    `json:"comm"`
}
```

This decoupling means formatters never import or know about eBPF types. If the kernel struct changes, only `main.go` (the conversion point) needs updating.

### 2. stdout/stderr Separation (`main.go`)

```go
// Operational logs → stderr (via log package)
log.Println("KernelLens active — watching syscalls...")

// Event data → stdout (via fmt package)
fmt.Println(formatter.Format(event))
```

This is the Unix convention. It means piping works cleanly:
```bash
sudo ./kernellens --format json | jq '.syscall_name'
```
The `jq` command only sees JSON lines — startup messages, filter logs, and errors stay on stderr and appear in the terminal but don't corrupt the pipe.

### 3. Prometheus Metrics Endpoint (`metrics.go`)

A lightweight HTTP server exposes metrics in Prometheus exposition format — **with zero external dependencies**:

```go
// metrics.go — the core counters

var (
    totalEvents atomic.Int64           // lock-free counter
    totalErrors atomic.Int64
    syscallMu     sync.RWMutex         // map needs a mutex
    syscallCounts = make(map[int32]int64)
)
```

The `/metrics` endpoint writes plain text that Prometheus can scrape:
```
# HELP kernellens_events_total Total syscall events captured.
# TYPE kernellens_events_total counter
kernellens_events_total 1073690

# HELP kernellens_events_by_syscall Events broken down by syscall ID.
# TYPE kernellens_events_by_syscall counter
kernellens_events_by_syscall{syscall_id="64"} 1067232
kernellens_events_by_syscall{syscall_id="98"} 2821
```

A `/healthz` endpoint returns `ok` for Kubernetes liveness probes.

## Data Flow

```
bpfEvent (kernel bytes)
    │
    ▼
binary.Read() decode in main.go
    │
    ▼
Event{} struct (user-space, JSON-tagged)
    │
    ├──► metricsEventInc()  →  atomic counters  →  /metrics HTTP endpoint
    │
    └──► formatter.Format() →  fmt.Println()    →  stdout
```

## Usage

```bash
# Default human-readable text
sudo ./kernellens
# 01:30:51.613 pid=15811  syscall=epoll_create1      ( 20) comm=kernellens

# JSON output — pipe to anything
sudo ./kernellens --format json
# {"timestamp":"2026-08-05T01:30:56Z","pid":15839,"syscall_id":20,"syscall_name":"epoll_create1","comm":"kernellens"}

# Enable Prometheus metrics on port 9090
sudo ./kernellens --metrics :9090
# curl http://localhost:9090/metrics
# curl http://localhost:9090/healthz
```

## Design Decisions

| Decision | Why |
|----------|-----|
| Interface for formatters | Adding CSV, logfmt, or protobuf output needs zero changes to main.go — Open/Closed Principle |
| JSONL not JSON array | Streaming-friendly: no buffering the whole stream, no trailing comma issues, native support in jq/Fluentd/ELK |
| Hand-rolled Prometheus | The `client_golang` library adds ~15MB to the binary and 40+ transitive deps. The exposition format is trivial plain text — we write it in 20 lines |
| `atomic.Int64` for counters | Lock-free on the hot path. Only the per-syscall map uses a mutex (Go maps aren't concurrency-safe) |
| Separate Event struct | Formatters should never depend on kernel internals. The `bpfEvent` is byte-layout-matched to C; `Event` is a clean Go type with JSON tags |

## What You Learn

1. **stdout vs stderr is not optional** — it's how Unix tools compose. `log` writes to stderr by default in Go, which is exactly right for operational messages.

2. **Prometheus is just HTTP + text** — the entire scraping protocol is `GET /metrics` returning lines like `my_counter{label="val"} 42`. Understanding this demystifies dashboards, alerting, and the whole monitoring stack.

3. **`sync/atomic` vs `sync.Mutex`** — atomics are lock-free and perfect for counters. Mutexes are needed for complex structures (maps, slices). Using atomics where possible avoids goroutine contention on the hot path.

4. **NDJSON is the streaming standard** — every log pipeline tool (Fluentd, Logstash, Vector, Elasticsearch) natively consumes newline-delimited JSON. Choosing this format means zero integration work.
