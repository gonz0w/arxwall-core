//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

/*
#include <sys/types.h>
#include <unistd.h>
static int arx_ntpd_caller(void) {
 uid_t r,e,s;gid_t gr,ge,gs;
 return getresuid(&r,&e,&s)==0 && getresgid(&gr,&ge,&gs)==0 &&
  r==65534 && e==r && s==r && gr==r && ge==r && gs==r && getgroups(0,NULL)==0;
}
*/
import "C"

import (
	"runtime"
	"syscall"
)

func supported() bool {
	release, err := syscall.Sysctl("kern.osrelease")
	return err == nil && release == "7.9" && runtime.GOARCH == "amd64"
}
func callerAllowed() bool { return C.arx_ntpd_caller() == 1 }
