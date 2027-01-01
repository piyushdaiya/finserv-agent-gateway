#!/usr/bin/env python3
"""Linux-hosted, no-privilege seccomp socket denial for synthetic replay test.
No change to host firewall/network; filter is inherited only by child process.
Refuses if libseccomp or a required syscall filter is unavailable.
"""
import ctypes
import errno
import os
import platform
import sys

def main():
    if platform.system()!='Linux' or len(sys.argv)<2:return 2
    lib=ctypes.CDLL('libseccomp.so.2',use_errno=True)
    lib.seccomp_init.argtypes=[ctypes.c_uint32];lib.seccomp_init.restype=ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes=[ctypes.c_char_p];lib.seccomp_syscall_resolve_name.restype=ctypes.c_int
    lib.seccomp_rule_add.argtypes=[ctypes.c_void_p,ctypes.c_uint32,ctypes.c_int,ctypes.c_uint];lib.seccomp_rule_add.restype=ctypes.c_int
    lib.seccomp_load.argtypes=[ctypes.c_void_p];lib.seccomp_load.restype=ctypes.c_int
    lib.seccomp_release.argtypes=[ctypes.c_void_p]
    ctx=lib.seccomp_init(0x7fff0000)
    if not ctx:return 2
    try:
        for name in (b'socket',b'socketpair',b'connect',b'bind',b'listen',b'accept',b'accept4',b'sendto',b'sendmsg',b'recvfrom',b'recvmsg'):
            nr=lib.seccomp_syscall_resolve_name(name)
            if nr<0 or lib.seccomp_rule_add(ctx,0x00050000|errno.EPERM,nr,0)!=0:return 2
        if lib.seccomp_load(ctx)!=0:return 2
    finally:lib.seccomp_release(ctx)
    os.execvp(sys.argv[1],sys.argv[1:])
    return 2
if __name__=='__main__':
    try:sys.exit(main())
    except OSError:print('HOLD_SECCOMP_UNAVAILABLE',file=sys.stderr);sys.exit(2)
