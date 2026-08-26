# Production Readiness #8: Dashboard & Visualization

## Problem

Scrolling events are good for debugging. They're terrible for monitoring. When KernelLens is running on a production server, you need answers at a glance:
- Which syscalls are hottest right now?
- Which processes are noisiest?
- Are we dropping events?
- Are there any alerts?

## Solution

Two visualization mechanisms were built — one for the terminal, one for Grafana.

### 1. Live Terminal Dashboard (`--dashboard`)

A real-time TUI built with raw ANSI escape codes — zero external dependencies:

```
  ══════════════════════════════════════════════════════════════════════
  KernelLens Dashboard    v0.8    uptime: 5s
  filters: sample_rate=1/10
  ══════════════════════════════════════════════════════════════════════
  PERFORMANCE
  Events/sec: 688       Drops/sec: 0       Drop rate: 0.00%
  Kernel total: 3607          User total: 359           Dropped: 0
  ──────────────────────────────────────────────────────────────────────
  TOP SYSCALLS                              TOP PROCESSES
   1. nanosleep      █████████████████████████  140   1. kernellens     179
   2. epoll_pwait    ███████                     43   2. systemd        45
   3. futex          ███████                     40   3. lima-guestagent 32
   4. newfstatat     ██████                      36   4. containerd     29
   5. ioctl          ██                          13   5. systemd-journal 26
   6. recvmsg        █                           11   6. systemd-logind 13
   7. gettid         █                           10   7. timeout        10
   8. sendmsg        █                            9   8. dbus-daemon    5
   9. read           █                            8   9. sshd-session   4
  10. clock_nanosleep █                            6  10. chronyd        4
  ──────────────────────────────────────────────────────────────────────
  RECENT ALERTS
  11:02:38 pid=78160  comm=kernellens       SUSPICIOUS: bpf — loads BPF programs
  ══════════════════════════════════════════════════════════════════════
  Press Ctrl-C to stop
```

The dashboard refreshes every second. It shows:
- **Header**: version, uptime, active filters
- **Performance**: events/sec, drops/sec, drop rate (color-coded: green/yellow/red)
- **Top 10 syscalls**: sorted by frequency with Unicode bar charts
- **Top 10 processes**: sorted by syscall count
- **Recent alerts**: last 8 alerts in reverse-chronological order

### 2. Grafana Dashboard (`deploy/grafana-dashboard.json`)

A pre-built Grafana dashboard that connects to the Prometheus metrics we expose:

**Panels:**
| Panel | Type | What it shows |
|-------|------|---------------|
| Events/sec | Stat | Current event rate with threshold colors |
| Drop Rate | Stat | Percentage of events lost (green/yellow/red) |
| Kernel Events Total | Stat | Total syscalls seen by the kernel |
| Errors Total | Stat | Decode/processing errors |
| Events Over Time | Time series | User-space vs kernel events/sec |
| Drops Over Time | Time series | Drop rate history (red fill) |
| Top Syscalls | Bar gauge | Top 15 syscalls by count (horizontal bars) |
| Syscall Rate Over Time | Time series | Top 10 syscalls rate history |

**Setup:**
```bash
# 1. Run KernelLens with Prometheus metrics
sudo ./kernellens --metrics :9090

# 2. Configure Prometheus to scrape KernelLens
# prometheus.yml:
# scrape_configs:
#   - job_name: kernellens
#     static_configs:
#       - targets: ['localhost:9090']

# 3. Import the dashboard in Grafana
#    → Dashboards → Import → Upload deploy/grafana-dashboard.json
#    → Select your Prometheus data source
```

## Implementation Details

### ANSI Escape Codes

The dashboard uses raw terminal control sequences — no TUI library:

```go
const (
    ansiClear   = "\033[2J"     // clear entire screen
    ansiHome    = "\033[H"      // move cursor to top-left
    ansiBold    = "\033[1m"     // bold text
    ansiReset   = "\033[0m"     // reset all formatting
    ansiRed     = "\033[31m"    // red foreground
    ansiGreen   = "\033[32m"    // green foreground
    ansiHideCur = "\033[?25l"   // hide cursor (cleaner UI)
    ansiShowCur = "\033[?25h"   // show cursor (restored on exit)
)
```

These are the same codes that `htop`, `top`, `vim`, and every terminal UI uses. The pattern: hide cursor → move to home → draw frame → repeat.

### Dashboard Architecture

```go
type Dashboard struct {
    objs          *bpfObjects        // reads per-CPU perf counters
    syscallCounts map[int32]int64    // cumulative per-syscall counts
    commCounts    map[string]int64   // cumulative per-process counts
    alerts        []string           // ring buffer of recent alerts
}
```

The event loop feeds events via `RecordEvent()`. The render loop (separate goroutine) reads kernel counters, sorts aggregations, and draws the screen every second. The mutex is held briefly during writes and reads.

### Drop Rate Color Coding

```go
dropColor := ansiGreen
if d.dropRate > 1 {
    dropColor = ansiYellow  // warning: >1% drops
}
if d.dropRate > 10 {
    dropColor = ansiRed     // critical: >10% drops
}
```

## Files Changed

| File | Role |
|------|------|
| `dashboard.go` | New: Dashboard struct, ANSI rendering, event aggregation, per-CPU perf reading |
| `main.go` | Added `--dashboard` flag, dashboard initialization, event routing |
| `deploy/grafana-dashboard.json` | New: Pre-built Grafana dashboard (8 panels) |

## Usage

```bash
# Terminal dashboard
sudo ./kernellens --dashboard
sudo ./kernellens --dashboard --sample-rate 10
sudo ./kernellens --dashboard --comm nginx

# Grafana setup
sudo ./kernellens --metrics :9090
# Import deploy/grafana-dashboard.json in Grafana UI
```

## Design Decisions

| Decision | Why |
|----------|-----|
| Raw ANSI codes, no TUI library | Zero dependencies. Teaches how terminal UIs actually work. Every serious CLI tool (htop, vim, tmux) uses these same escape sequences. |
| Render to stderr, not stdout | The dashboard is an operational view (stderr). Stdout remains clean for piping. You can even combine: `--dashboard 2>/dev/tty` and pipe stdout elsewhere. |
| 1-second refresh rate | Fast enough to feel "live", slow enough to not burn CPU. htop uses 1.5s by default. |
| Hide cursor during render | `\033[?25l` prevents the cursor from flickering as we redraw. Restored on exit with `\033[?25h`. |
| Ring buffer for alerts | Fixed-size (8 entries), oldest overwritten. Prevents unbounded memory growth on systems with many alerts. |
| Dashboard reads perf maps directly | Instead of relying on PerfMonitor, the dashboard reads kernel counters in its own render loop. Self-contained, no coupling between features. |
| Grafana dashboard as JSON file | Users import it once. No Grafana plugin to install, no API calls. The JSON format is Grafana's native import/export format. |

## What You Learn

1. **Terminal UIs are just escape codes.** Every character-mode UI (htop, vim, less, tmux) works by writing ANSI escape sequences: `\033[2J` clears the screen, `\033[H` moves home, `\033[31m` sets red text. There's no magic — it's just text with embedded control characters. Learning these sequences demystifies all terminal applications.

2. **The render loop pattern: clear → draw → sleep → repeat.** This is the same game loop used in video games: read input, update state, render frame. The dashboard reads kernel counters (input), updates aggregations (state), draws the screen (render), and sleeps 1 second.

3. **Aggregation in user-space, not kernel.** The kernel sends raw events. User-space maintains sorted maps of syscall counts and process counts. This separation keeps the kernel program simple and the aggregation logic easy to change.

4. **Grafana's import format is just JSON.** A Grafana dashboard is a JSON document with panels, targets (PromQL queries), and display config. You don't need a Grafana plugin or the Grafana API to create dashboards — just generate the JSON and import it.

5. **Unicode bar charts in the terminal.** The `█` character (U+2588 Full Block) creates clean horizontal bar charts. The bar width is proportional to the count: `barLen = count / maxCount * maxWidth`. This is how tools like `sparkline`, `termgraph`, and many CLI monitoring tools render charts.

6. **Ring buffers for bounded-memory collections.** The alert list uses a fixed-size array with a rotating head index. When full, new entries overwrite the oldest. This guarantees O(1) insertion and bounded memory regardless of how many alerts fire — essential for long-running monitoring tools.
