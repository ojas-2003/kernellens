//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime"
	"sort"
)

// ── OCI Seccomp Profile types ──────────────────────────────────────────
// These match the OCI runtime spec for seccomp profiles. The generated
// JSON can be used directly with Docker (--security-opt seccomp=profile.json)
// or Kubernetes (seccompProfile in pod spec).

type SeccompProfile struct {
	DefaultAction string          `json:"defaultAction"`
	Architectures []string        `json:"architectures,omitempty"`
	Syscalls      []SeccompFilter `json:"syscalls"`
}

type SeccompFilter struct {
	Names  []string `json:"names"`
	Action string   `json:"action"`
}

// goarchToSeccompArch maps Go's GOARCH to OCI seccomp architecture constants.
var goarchToSeccompArch = map[string]string{
	"arm64": "SCMP_ARCH_AARCH64",
	"amd64": "SCMP_ARCH_X86_64",
	"386":   "SCMP_ARCH_X86",
	"arm":   "SCMP_ARCH_ARM",
}

// GenerateSeccompProfile creates an OCI-compatible seccomp profile from
// observed syscalls. The profile uses a default-deny policy (SCMP_ACT_ERRNO)
// and only allows syscalls that were observed during the run.
func GenerateSeccompProfile(engine *BaselineEngine, table SyscallTable) SeccompProfile {
	observed := engine.ObservedSyscalls()

	// Resolve IDs to names and sort for deterministic output
	names := make([]string, 0, len(observed))
	for _, id := range observed {
		name := table.Resolve(id)
		if name != "" && name != fmt.Sprintf("unknown(%d)", id) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	// Build the profile
	profile := SeccompProfile{
		DefaultAction: "SCMP_ACT_ERRNO",
		Syscalls: []SeccompFilter{
			{
				Names:  names,
				Action: "SCMP_ACT_ALLOW",
			},
		},
	}

	// Set architecture if known
	if arch, ok := goarchToSeccompArch[runtime.GOARCH]; ok {
		profile.Architectures = []string{arch}
	}

	return profile
}

// WriteSeccompProfile generates and writes the profile to a file.
func WriteSeccompProfile(path string, engine *BaselineEngine, table SyscallTable) error {
	profile := GenerateSeccompProfile(engine, table)

	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling seccomp profile: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("writing seccomp profile: %w", err)
	}

	log.Printf("seccomp: wrote profile with %d allowed syscalls to %s",
		len(profile.Syscalls[0].Names), path)
	return nil
}
