//go:build openbsd && cgo

// SPDX-License-Identifier: BSD-3-Clause

package openbsd

/*
#include <sys/types.h>
#include <sys/socket.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

_Static_assert(sizeof(uid_t) == sizeof(unsigned int), "UID width mismatch");
_Static_assert(sizeof(gid_t) == sizeof(unsigned int), "GID width mismatch");

// Capture errno in the same C call, before cgo returns to another Go thread.
static int arx_peer(int fd, unsigned int *uid, unsigned int *gid) {
	uid_t u;
	gid_t g;
	if (getpeereid(fd, &u, &g) == -1) return errno;
	*uid = u;
	*gid = g;
	return 0;
}
static int arx_pledge(const char *p, const char *e) {
	return pledge(p, e) == -1 ? errno : 0;
}
static int arx_unveil(const char *p, const char *v) {
	return unveil(p, v) == -1 ? errno : 0;
}
*/
import "C"

import (
	"net"
	"syscall"
	"unsafe"
)

func nativeError(code C.int) error {
	if code == 0 {
		return nil
	}
	return syscall.Errno(code)
}

func peerIdentity(conn *net.UnixConn) (Identity, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return Identity{}, err
	}
	var identity Identity
	var nativeErr error
	err = raw.Control(func(fd uintptr) {
		if fd > (1<<31)-1 {
			nativeErr = ErrInvalidInput
			return
		}
		var uid, gid C.uint
		nativeErr = nativeError(C.arx_peer(C.int(fd), &uid, &gid))
		if nativeErr == nil {
			identity = Identity{uint32(uid), uint32(gid)}
		}
	})
	if err != nil {
		return Identity{}, err
	}
	return identity, nativeErr
}

func pledge(promises string, execPromises *string) error {
	p := C.CString(promises)
	defer C.free(unsafe.Pointer(p))
	var e *C.char
	if execPromises != nil {
		e = C.CString(*execPromises)
		defer C.free(unsafe.Pointer(e))
	}
	return nativeError(C.arx_pledge(p, e))
}

func unveil(path, permissions string) error {
	p, v := C.CString(path), C.CString(permissions)
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(v))
	return nativeError(C.arx_unveil(p, v))
}

func lockUnveil() error { return nativeError(C.arx_unveil(nil, nil)) }
