//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

// Disposable dual-role failure image. Mode is selected at build time only.
package main

/*
#cgo CFLAGS: -Wall -Wextra -Werror
#include <sys/types.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
static void stall(void) { for (;;) pause(); }
static void failure(int mode) {
 const char frame[] = "{\"version\":1,\"rules\":{\"scope\":\"main-labelled-only\",\"scanned\":0,\"counters\":[]}}";
 if (mode == 1) { close(1); stall(); }
 if (mode == 2 || mode == 6) {
  pid_t child = fork();
  if (child < 0) _exit(71);
  if (!child) { if (mode == 6) close(1); stall(); }
  if (mode == 6 && write(1, frame, sizeof(frame)-1) != (ssize_t)(sizeof(frame)-1)) _exit(71);
  _exit(0);
 }
 if (mode == 3) {
  char chunk[4096] = {0};
  for (;;) if (write(1, chunk, sizeof(chunk)) < 0) _exit(71);
 }
 if (mode == 4) { (void)write(1, frame, sizeof(frame)-1); _exit(71); }
 if (mode == 5) { (void)write(1, "{}", 2); _exit(0); }
 if (mode == 7) {
  for (;;) {
   pid_t child = fork();
   if (!child) { close(1); stall(); }
   if (child < 0) {
    if (errno != EAGAIN || write(1, frame, sizeof(frame)-1) != (ssize_t)(sizeof(frame)-1)) _exit(71);
    _exit(0);
   }
  }
 }
 _exit(71);
}
*/
import "C"

import (
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/gonz0w/arxwall-core/internal/pfruleworker"
)

var fixtureMode string // -X at native build; never argv/env or public input.

func main() {
	mode, err := strconv.Atoi(fixtureMode)
	env := os.Environ()
	if err != nil || mode < 1 || mode > 7 || len(env) != 2 || env[0] != "LANG=C" || env[1] != "LC_ALL=C" {
		os.Exit(71)
	}
	if len(os.Args) == 1 {
		C.failure(C.int(mode))
		os.Exit(71)
	}
	if len(os.Args) != 2 || os.Args[1] != "--supervise" {
		os.Exit(71)
	}
	watchdog := time.AfterFunc(6*time.Second, func() { os.Exit(70) })
	defer watchdog.Stop()
	data, err := pfruleworker.SuperviseOneShot()
	if err != nil {
		switch {
		case errors.Is(err, pfruleworker.ErrWorkerTimeout):
			os.Exit(72)
		case errors.Is(err, pfruleworker.ErrWorkerLimit):
			os.Exit(73)
		case errors.Is(err, pfruleworker.ErrWorkerExit):
			os.Exit(74)
		case errors.Is(err, pfruleworker.ErrFrame):
			os.Exit(75)
		default:
			os.Exit(71)
		}
	}
	if n, err := os.Stdout.Write(data); err != nil || n != len(data) {
		os.Exit(71)
	}
}
