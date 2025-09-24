#ifndef __JAILCEL_SYSCALLS_H__
#define __JAILCEL_SYSCALLS_H__

#define _GNU_SOURCE
#include <sched.h>
#include <linux/sched.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define clone3(CL_ARGS) syscall(SYS_clone3, CL_ARGS, sizeof(struct clone_args))
#define pidfd_kill(PIDFD, SIG) syscall(SYS_pidfd_send_signal, PIDFD, SIG, NULL, 0)
#define pivot_root(NEW_ROOT,PUT_OLD) syscall(SYS_pivot_root, NEW_ROOT, PUT_OLD)

#endif
