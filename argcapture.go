//go:build linux

package main

import (
	"log"
)

// knownStringArgs maps syscall names to the arg index that holds a string
// pointer (typically a file path). This is architecture-independent — we
// use names here, then resolve to arch-specific numbers at runtime via
// the SyscallTable.
//
// Example: openat(int dirfd, const char *pathname, int flags)
//          → arg index 1 is the pathname string
var knownStringArgs = map[string]uint8{
	// File open / create
	"openat":  1, // openat(dirfd, pathname, flags, mode)
	"open":    0, // open(pathname, flags, mode)       — may not exist on aarch64
	"creat":   0, // creat(pathname, mode)

	// Execution
	"execve":   0, // execve(filename, argv, envp)
	"execveat": 1, // execveat(dirfd, filename, argv, envp, flags)

	// File metadata
	"statx":      1, // statx(dirfd, pathname, flags, mask, buf)
	"newfstatat": 1, // newfstatat(dirfd, pathname, buf, flags)
	"faccessat":  1, // faccessat(dirfd, pathname, mode)
	"faccessat2": 1, // faccessat2(dirfd, pathname, mode, flags)
	"readlinkat": 1, // readlinkat(dirfd, pathname, buf, bufsize)

	// File modification
	"unlinkat":  1, // unlinkat(dirfd, pathname, flags)
	"mkdirat":   1, // mkdirat(dirfd, pathname, mode)
	"mknodat":   1, // mknodat(dirfd, pathname, mode, dev)
	"renameat":  1, // renameat(olddirfd, oldpath, newdirfd, newpath)
	"renameat2": 1, // renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
	"symlinkat": 0, // symlinkat(target, dirfd, linkpath)
	"linkat":    1, // linkat(olddirfd, oldpath, newdirfd, newpath, flags)
	"fchmodat":  1, // fchmodat(dirfd, pathname, mode)
	"fchownat":  1, // fchownat(dirfd, pathname, owner, group, flags)

	// Directory
	"chdir": 0, // chdir(path)
	"chroot": 0, // chroot(path)

	// Mount
	"mount":  0, // mount(source, target, fstype, flags, data)
	"umount2": 0, // umount2(target, flags)

	// File truncation
	"truncate": 0, // truncate(path, length)
}

// ConfigureArgCapture populates the str_arg_config BPF map so the kernel
// knows which syscall args to read as strings. Uses the syscall table to
// resolve names → arch-specific numbers.
func ConfigureArgCapture(objs *bpfObjects, table SyscallTable) {
	configured := 0
	for name, argIdx := range knownStringArgs {
		id, ok := table.LookupID(name)
		if !ok {
			continue // syscall doesn't exist on this arch — skip
		}
		if err := objs.StrArgConfig.Put(id, argIdx); err != nil {
			log.Printf("argcapture: failed to configure %s (%d): %v", name, id, err)
			continue
		}
		configured++
	}
	log.Printf("argcapture: configured string capture for %d syscalls", configured)
}
