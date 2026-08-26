//go:build linux

// KernelLens — the USERSPACE half. Loads the kernel program, attaches it,
// then reads events off the ring buffer and prints them.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -type event bpf trace.bpf.c

// Build-time variables — injected via `go build -ldflags`.
// Example: go build -ldflags "-X main.version=1.0.0 -X main.commit=$(git rev-parse --short HEAD)"
var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

func main() {
	// ── CLI flags ──────────────────────────────────────────────────────
	showVersion := flag.Bool("version", false, "Print version and exit")
	configPath := flag.String("config", "", "Load settings from JSON config file")
	format := flag.String("format", "text", "Output format: text, json")
	metricsAddr := flag.String("metrics", "", "Prometheus metrics address (e.g., :9090)")
	filterPID := flag.Uint("pid", 0, "Only capture events from this PID (0 = all)")
	filterSyscalls := flag.String("syscall", "", "Comma-separated syscall IDs to capture (e.g., 59,1,0)")
	filterComm := flag.String("comm", "", "Only capture events from this command name")
	baselineDur := flag.Duration("baseline", 0, "Learning period for anomaly detection (e.g., 30s, 2m)")
	seccompOut := flag.String("seccomp-out", "", "Write OCI seccomp profile to this file on exit")
	alertsOnly := flag.Bool("alerts-only", false, "Only print events that trigger alerts (requires --baseline)")
	sampleRate := flag.Uint("sample-rate", 0, "Emit every Nth event (0 or 1 = no sampling)")
	statsInterval := flag.Duration("stats-interval", 0, "How often to log performance stats (e.g., 10s; 0 = disabled)")
	dashboardMode := flag.Bool("dashboard", false, "Show live terminal dashboard instead of scrolling events")
	latencyMode := flag.Bool("latency", false, "Enable sys_exit tracking for return values and syscall latency")
	slowThreshold := flag.Duration("slow", 0, "Alert on syscalls slower than this (e.g., 10ms, 100ms)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("kernellens %s (commit=%s, built=%s)\n", version, commit, date)
		os.Exit(0)
	}

	// ── Load config file (if provided) — CLI flags override config ─────
	if *configPath != "" {
		cfg, err := LoadConfig(*configPath)
		if err != nil {
			log.Fatalf("config: %v", err)
		}
		applyConfig(cfg, format, metricsAddr, filterPID, filterSyscalls,
			filterComm, baselineDur, seccompOut, alertsOnly, sampleRate, statsInterval)
		log.Printf("config: loaded from %s", *configPath)
	}

	// ── Parse filter config ────────────────────────────────────────────
	syscallIDs, err := ParseSyscallFlag(*filterSyscalls)
	if err != nil {
		log.Fatalf("bad --syscall flag: %v", err)
	}
	filterCfg := FilterConfig{
		PID:      uint32(*filterPID),
		Syscalls: syscallIDs,
		Comm:     *filterComm,
	}

	// ── Output formatter ───────────────────────────────────────────────
	var formatter Formatter
	switch *format {
	case "json":
		formatter = &JSONFormatter{}
	case "text":
		formatter = &TextFormatter{}
	default:
		log.Fatalf("unknown format: %s (supported: text, json)", *format)
	}

	// ── Prometheus metrics server (optional) ───────────────────────────
	if *metricsAddr != "" {
		go startMetricsServer(*metricsAddr)
		log.Printf("Prometheus metrics at http://%s/metrics", *metricsAddr)
	}

	// STEP 1: lift memlock cap for BPF.
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// STEP 2: load the compiled eBPF program + maps into the kernel.
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	// STEP 2.5: load syscall table from this system's kernel headers.
	syscallTable := LoadSyscallTable()

	// STEP 2.6: apply kernel-side filters BEFORE attaching.
	if err := ApplyKernelFilters(&objs, filterCfg); err != nil {
		log.Fatalf("applying filters: %v", err)
	}

	// STEP 2.7: configure argument capture.
	ConfigureArgCapture(&objs, syscallTable)

	// STEP 2.8: configure sampling rate (kernel-side).
	if *sampleRate > 1 {
		key := uint32(0)
		val := uint32(*sampleRate)
		if err := objs.ConfigSampleRate.Put(key, val); err != nil {
			log.Fatalf("setting sample rate: %v", err)
		}
		log.Printf("sampling: emitting every %d-th event (after filters)", *sampleRate)
	}

	// STEP 2.9: initialize anomaly detection engine.
	engine := NewBaselineEngine(*baselineDur, syscallTable)

	// STEP 2.10: start performance monitor.
	perfMon := NewPerfMonitor(&objs, *statsInterval)
	perfMon.Start()

	// STEP 2.11: initialize dashboard if requested.
	var dash *Dashboard
	if *dashboardMode {
		filterDesc := buildFilterDesc(filterCfg, *sampleRate)
		dash = NewDashboard(filterDesc, &objs)
	}

	// STEP 2.12: enable latency tracking if requested.
	if *latencyMode {
		key := uint32(0)
		val := uint8(1)
		if err := objs.ConfigLatency.Put(key, val); err != nil {
			log.Fatalf("enabling latency: %v", err)
		}
		log.Println("latency: sys_exit tracking enabled — capturing return values and syscall duration")
	}

	// STEP 3: attach to the tracepoints.
	tp, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.HandleSysEnter, nil)
	if err != nil {
		log.Fatalf("attaching sys_enter tracepoint: %v", err)
	}
	defer tp.Close()

	// Attach sys_exit tracepoint (only useful when --latency is enabled,
	// but the handler returns immediately if no entry timestamp is found).
	if *latencyMode {
		tpExit, err := link.Tracepoint("raw_syscalls", "sys_exit", objs.HandleSysExit, nil)
		if err != nil {
			log.Fatalf("attaching sys_exit tracepoint: %v", err)
		}
		defer tpExit.Close()
	}

	// STEP 4: open the ring buffer reader.
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf: %v", err)
	}
	defer rd.Close()

	// Handle both SIGINT (Ctrl-C) and SIGTERM (kill, timeout, systemd stop).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		rd.Close()
	}()

	// Start dashboard render loop if in dashboard mode.
	dashStop := make(chan struct{})
	if dash != nil {
		go dash.StartRenderLoop(time.Second, dashStop)
	} else {
		log.Println("KernelLens active — watching syscalls... press Ctrl-C to stop")
	}

	// STEP 5: read events, detect anomalies, format, and print.
	var e bpfEvent
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break // exit the loop to run shutdown logic
			}
			metricsErrorsInc()
			continue
		}
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e); err != nil {
			metricsErrorsInc()
			continue
		}
		comm := string(bytes.TrimRight(e.Comm[:], "\x00"))

		if !MatchesCommFilter(comm, filterCfg.Comm) {
			continue
		}

		strArg := ""
		if n := bytes.IndexByte(e.StrArg[:], 0); n > 0 {
			strArg = string(e.StrArg[:n])
		} else if e.StrArg[0] != 0 {
			strArg = string(e.StrArg[:])
		}

		event := Event{
			Timestamp:   time.Now(),
			PID:         e.Pid,
			SyscallID:   e.SyscallId,
			SyscallName: syscallTable.Resolve(e.SyscallId),
			Comm:        comm,
			Args:        e.Args,
			StrArg:      strArg,
			EventType:   e.EventType,
			RetVal:      e.RetVal,
			DurationNs:  e.DurationNs,
		}

		// Run anomaly detection (enter events only — exits don't need baseline checks)
		if event.EventType == 0 {
			event.Alert = engine.Process(event)
		}

		// Slow syscall alerting (exit events only)
		if event.EventType == 1 && *slowThreshold > 0 {
			if time.Duration(event.DurationNs) > *slowThreshold {
				event.Alert = fmt.Sprintf("SLOW SYSCALL: %s took %s (threshold: %s)",
					event.SyscallName, formatDuration(event.DurationNs), *slowThreshold)
			}
		}

		metricsEventInc(event.SyscallID)

		// Dashboard mode: feed events to dashboard (perf is read in render loop)
		if dash != nil {
			dash.RecordEvent(event)
			continue
		}

		// In alerts-only mode, suppress non-alert events
		if *alertsOnly && event.Alert == "" {
			continue
		}

		fmt.Println(formatter.Format(event))
	}

	// ── Shutdown ──────────────────────────────────────────────────────
	close(dashStop) // stop dashboard render loop (no-op if not running)
	perfMon.Stop()

	// Print final performance summary
	finalEvents := readPerCPUSum(objs.KernelEventCounter)
	finalDrops := readPerCPUSum(objs.DropCounter)
	if finalEvents > 0 || finalDrops > 0 {
		dropPct := 0.0
		if finalEvents > 0 {
			dropPct = float64(finalDrops) / float64(finalEvents) * 100
		}
		log.Printf("[PERF] final: kernel_events=%d  dropped=%d  drop_rate=%.2f%%  user_events=%d",
			finalEvents, finalDrops, dropPct, totalEvents.Load())
	}

	// Write seccomp profile if requested
	if *seccompOut != "" {
		if err := WriteSeccompProfile(*seccompOut, engine, syscallTable); err != nil {
			log.Fatalf("seccomp: %v", err)
		}
	}
}

// buildFilterDesc creates a human-readable summary of active filters for the dashboard header.
func buildFilterDesc(cfg FilterConfig, sampleRate uint) string {
	var parts []string
	if cfg.PID != 0 {
		parts = append(parts, fmt.Sprintf("pid=%d", cfg.PID))
	}
	if len(cfg.Syscalls) > 0 {
		parts = append(parts, fmt.Sprintf("syscalls=%v", cfg.Syscalls))
	}
	if cfg.Comm != "" {
		parts = append(parts, fmt.Sprintf("comm=%s", cfg.Comm))
	}
	if sampleRate > 1 {
		parts = append(parts, fmt.Sprintf("sample_rate=1/%d", sampleRate))
	}
	if len(parts) == 0 {
		return "filters: none (all syscalls)"
	}
	return "filters: " + strings.Join(parts, "  ")
}
