//go:build linux

package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"regexp"
	"runtime"
	"strconv"
)

// SyscallTable maps syscall IDs to their human-readable names.
// Built dynamically at startup by parsing the running system's kernel headers.
type SyscallTable map[int32]string

// Resolve returns the human name for a syscall ID, or "unknown(N)" if not found.
func (t SyscallTable) Resolve(id int32) string {
	if name, ok := t[id]; ok {
		return name
	}
	return fmt.Sprintf("unknown(%d)", id)
}

// LookupID returns the syscall number for a given name on this architecture.
// Returns (id, true) if found, (0, false) otherwise.
func (t SyscallTable) LookupID(name string) (int32, bool) {
	for id, n := range t {
		if n == name {
			return id, true
		}
	}
	return 0, false
}

// archTriplet maps Go's GOARCH to the Linux header directory name.
var archTriplet = map[string]string{
	"arm64": "aarch64-linux-gnu",
	"amd64": "x86_64-linux-gnu",
	"386":   "i386-linux-gnu",
	"arm":   "arm-linux-gnueabihf",
}

// headerSearchPaths returns the list of header files to try, in priority order.
// Architecture-specific first, then generic fallback.
func headerSearchPaths() []string {
	paths := []string{}

	// 1. Architecture-specific header (most accurate)
	if triplet, ok := archTriplet[runtime.GOARCH]; ok {
		paths = append(paths,
			fmt.Sprintf("/usr/include/%s/asm/unistd_64.h", triplet),
			fmt.Sprintf("/usr/include/%s/asm/unistd.h", triplet),
		)
	}

	// 2. Symlinked path (some distros like Alpine)
	paths = append(paths, "/usr/include/asm/unistd_64.h", "/usr/include/asm/unistd.h")

	// 3. Generic fallback (works on most architectures)
	paths = append(paths, "/usr/include/asm-generic/unistd.h")

	return paths
}

// Regex to match lines like: #define __NR_execve 221
var nrRegex = regexp.MustCompile(`^#define\s+__NR_(\w+)\s+(\d+)`)

// parseHeader reads a single header file and extracts syscall number→name mappings.
func parseHeader(path string) (SyscallTable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	table := make(SyscallTable)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		matches := nrRegex.FindStringSubmatch(scanner.Text())
		if matches == nil {
			continue
		}
		name := matches[1]
		num, err := strconv.ParseInt(matches[2], 10, 32)
		if err != nil {
			continue
		}
		// Skip internal markers like __NR_syscalls (the count of syscalls)
		if name == "syscalls" {
			continue
		}
		table[int32(num)] = name
	}
	return table, scanner.Err()
}

// LoadSyscallTable tries each header search path in order and returns the
// first one that successfully parses. This runs once at startup.
func LoadSyscallTable() SyscallTable {
	for _, path := range headerSearchPaths() {
		table, err := parseHeader(path)
		if err != nil {
			continue // file doesn't exist or can't be read — try next
		}
		if len(table) > 0 {
			log.Printf("syscall table: loaded %d entries from %s (arch=%s)", len(table), path, runtime.GOARCH)
			return table
		}
	}
	log.Printf("syscall table: no header found — syscall IDs will be shown as numbers")
	return make(SyscallTable)
}
