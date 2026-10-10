// SPDX-License-Identifier: BSD-3-Clause

// Fixed one-shot native entry. It requires the C launcher; no installed service.
package main

import (
	"errors"
	"os"
	"time"

	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
)

func main() {
	mode := entryMode(os.Args, os.Environ())
	if mode == 0 {
		os.Exit(71)
	}
	watchdog := time.AfterFunc(6*time.Second, func() { os.Exit(70) })
	defer watchdog.Stop()
	var data []byte
	var err error
	if mode == 1 {
		data, err = pfruleworker.CollectOneShot()
	} else {
		data, err = pfruleworker.SuperviseOneShot()
	}
	if err != nil {
		os.Exit(exitCode(err))
	}
	if n, err := os.Stdout.Write(data); err != nil || n != len(data) {
		os.Exit(71)
	}
}

func entryMode(args, env []string) int {
	if len(args) == 0 || args[0] != "/worker" {
		return 0
	}
	if len(env) != 2 || env[0] != "LANG=C" || env[1] != "LC_ALL=C" {
		return 0
	}
	if len(args) == 1 {
		return 1
	}
	if len(args) == 2 && args[1] == "--supervise" {
		return 2
	}
	return 0
}

func exitCode(err error) int {
	switch {
	case errors.Is(err, pfruleworker.ErrWorkerTimeout):
		return 72
	case errors.Is(err, pfruleworker.ErrWorkerLimit):
		return 73
	case errors.Is(err, pfruleworker.ErrWorkerExit):
		return 74
	case errors.Is(err, pfruleworker.ErrFrame):
		return 75
	default:
		return 71
	}
}
