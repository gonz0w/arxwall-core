//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause
package ntpdstatus

/*
#cgo arxwall_observe80 CFLAGS: -DARX_OBSERVE80
#include <sys/types.h>
#include <unistd.h>
static int arx_ntpd_caller(void) {
 uid_t r,e,s;gid_t gr,ge,gs;
#ifdef ARX_OBSERVE80
 gid_t group;
 int n = getgroups(1, &group);
 return getresuid(&r,&e,&s)==0 && getresgid(&gr,&ge,&gs)==0 &&
  r==32762 && e==r && s==r && gr==r && ge==r && gs==r &&
  (n==0 || (n==1 && group==32762));
#else
 return getresuid(&r,&e,&s)==0 && getresgid(&gr,&ge,&gs)==0 &&
  r==65534 && e==r && s==r && gr==r && ge==r && gs==r && getgroups(0,NULL)==0;
#endif
}
*/
import "C"

import (
	"runtime"
	"syscall"
)

func supported() bool {
	release, err := syscall.Sysctl("kern.osrelease")
	return err == nil && ((observerGroup == 65534 && release == "7.9") || (observerGroup == 32762 && release == "8.0")) && runtime.GOARCH == "amd64"
}
func callerAllowed() bool { return C.arx_ntpd_caller() == 1 }
