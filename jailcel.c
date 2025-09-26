/** 
 * jailcel - simple sandbox for potentially insecure applications via isolation
 *
 * Usage:
 * jailcel [OPTIONS] cmd [args...]
 *
 * By default it will run cmd in a new namespace, and sets a tmpfs root that contains the bare minimum to run an isolated application. This means:
 * - A bare minimum /dev directory (null, random, etc.)
 * - ...
 * In addition, it can setup networking capabiltiies without any privileges using pasta.
 * You'll need to bind-mount the application that'll be ran with cmd
 *
 * Options:
 * --bind src dst
 * --ro-bind src dst
 * --net-pasta
 */

#define _GNU_SOURCE
#include <string.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <sched.h>
#include <stdlib.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <poll.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <sys/capability.h>
#include <linux/limits.h>
#include <linux/sched.h>
#include <stdbool.h>

#include "util.h"
#include "unveil.h"
#include "xsnprintf.h"
#include "syscalls.h"

#define MAX(A,B) (A>B ? A:B)
#define error_log(...) fprintf(stderr, __VA_ARGS__)

// Buffer to be used and abused. sharing this pointer globally is fine, as we never
// 	share memory between processes.
static char* buf = { 0 };

static int syncpipe1[2] = { -1, -1 };
static int syncpipe2[2] = { -1, -1 };
static struct context ctx = { 0 };

int fn_child_exec(size_t sz_buf, uid_t outer_uid, uid_t outer_gid) {
	int i = 0;
	int err = 0;

//	printf("pointer passed to fn_child_exec %p\n", arg);
//	printf("child outer_uid %d\n", farg->outer_gid);

	//// for child, we write to syncpipe1, and read syncpipe2

	if (map_ugid(buf, sz_buf, outer_uid, outer_gid) < 0) {
		error_log("could not map uid_map and gid_map\n");
		err = 1;
		// wait until write to return
	}

	if (unveil(buf, sz_buf, ctx.v_bind_mnts.binds, ctx.v_bind_mnts.n_binds) != 0) {
		error_log("could not unveil\n");
		err = 1;
	}

	for (i = 0; i < ctx.v_symlinks.n_symlinks; i++) {
		if (symlink(ctx.v_symlinks.symlinks[i].target,
			    ctx.v_symlinks.symlinks[i].linkpath) < 0)
		{
			error_log("one of symlink could not linked\n");
			err = 1;
		}
	}

	buf[0] = (err) ? 'x' : '\0';
	if (write(syncpipe1[1], buf, 1) != 1) {
		error_log("could not write to syncpipe1\n");
		err = 1;
	}
	if (err) {
		return 1;
	}

	// wait for additional configuration from parent (i.e. pasta)
	if (read(syncpipe2[0], buf, 1) != 1) {
		error_log("could not read syncpipe2\n");
		return 1;
	}
	if (buf[0] != '\0') {
		error_log("received non-OK wait from parent, child_exec exiting...\n");
		return 1;
	}

	// TODO: Drop all privileges before execing + Unveil
	// Also do some additional stuff before dropping (i.e. routing)

	if (cap_set_mode(CAP_MODE_NOPRIV)) {
		error_log("couldn't set mode\n");
		return 1;
	}
	execvp(ctx.cmd, (char *const*)ctx.argv);
	error_log("could not exec: %s\n", strerror(errno));

	return 1;
}

int fn_child_pasta(size_t sz_buf, int clone_pid) {
	// TODO: ideally, we want to pass in clone_pidfd instead of just pid
	// args is pointer to clone_pid (int)
	int nullfd;

	if (setpgid(0, 0) < 0) {
		return 1;
	}
	if ( (nullfd = open("/dev/null", O_RDWR|O_CLOEXEC)) < 0) {
		return 1;
	}

	dup2(nullfd, 0);
	dup2(nullfd, 1);
	dup2(nullfd, 2);

	if (xsnprintf(buf, sz_buf, "%d", clone_pid) < 0) {
		error_log("exceeded buffer\n");
		return 1;
	}
	/** TODO: Consider clearing environment? */
	execlp("pasta", "pasta", "-f", "-i", "wg0", "--outbound-if4", "wg0", "--config-net", buf, (char*)NULL);
	error_log("could not exec pasta\n");

	return 1;
}

int main(int argc, const char* const argv[]) {
	// unshare() -> net,user
	// fork(), run pasta
	// fork()
	// \-> As child:
		// unshare() -> ...rest of namespaces
		// drop all capabilities
		// exec cmd

	//char clone_stk1[SZ_CLONE_STK] = { 0 };
	//char clone_stk2[SZ_CLONE_STK] = { 0 };
	//struct child_exec_args farg = { 0 };
	int wstatus = 0;
	int err = 0;
	struct clone_args cl_args1 = { 0 };
	struct clone_args cl_args2 = { 0 };
	int clone_pid = 0;
	int clone_pidfd = 0; 
	int pasta_pidfd = 0;
	int pasta_pid = 0;
	uid_t outer_euid = -1;
	gid_t outer_egid = -1;
	struct pollfd pfd1 = { 0 };
	struct pollfd pfd2 = { 0 };
	struct pollfd pfds[2] = { 0 };
	int poll_res = 0;
	bool pasta_started = false;
	bool heap_freed = false;
	size_t sz_buf = MAX(4096, PATH_MAX);
	int c_pfds, n_pfds;

	pasta_started = false;
	c_pfds = n_pfds = 0;
	pfd1.fd = pfd2.fd = -1;

	if ( (outer_euid = geteuid()) == 0) {
		error_log("running as root is not supported!\n");
		return 1;
	}
	if ( (outer_egid = getegid()) == 0) {
		error_log("running as root is not supported!\n");
		return 1;
	}
	if ( (err = parse_args(&ctx, argc, argv) != 0) ) {
		error_log("invalid arguments\n");
		return 1;
	}
	if ( ((err = pipe2(syncpipe1, O_CLOEXEC)) < 0) || (err = pipe2(syncpipe2, O_CLOEXEC) < 0)) {
		error_log("could not create pipes\n");
		return 1;
	}

/**
 *
 *	Below here we need to clean up file descriptors, heap memory, etc. before returning
 *
**/

	if (!(buf = malloc(sz_buf))) {
		error_log("could not alloc heap for buf\n");
	}

	//farg.syncpipe1[0] = syncpipe1[0];
	//farg.syncpipe1[1] = syncpipe1[1];
	//farg.syncpipe2[0] = syncpipe2[0];
	//farg.syncpipe2[1] = syncpipe2[1];
	//farg.outer_uid = outer_euid;
	//farg.outer_gid = outer_egid;
	//farg.ctx = &ctx;
	//printf("parent farg pointer: %p\n", &farg);

	cl_args1.flags = CLONE_NEWCGROUP|CLONE_NEWIPC|CLONE_NEWNET|CLONE_NEWNS|
			CLONE_NEWPID|CLONE_NEWTIME|CLONE_NEWUSER|CLONE_NEWUTS|
			CLONE_PIDFD;
	cl_args1.exit_signal = SIGCHLD;
	cl_args1.stack = 0;
	cl_args1.stack_size = 0;
	cl_args1.pidfd = (uint64_t)&clone_pidfd;

	 switch (clone_pid = clone3(&cl_args1)) {
	 case -1:
	 	error_log("could not clone exec child\n");
		err = 1;
		goto cleanup;
	 case 0:
		fn_child_exec(sz_buf, outer_euid, outer_egid);
		err = 1;
		goto cleanup;
	 default:
	 	break;
	 }

	//clone_pid = clone(fn_child_exec, 
	//	clone_stk1+SZ_CLONE_STK, 
	//	CLONE_NEWCGROUP|CLONE_NEWIPC|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWTIME|CLONE_NEWUSER|CLONE_NEWUTS|SIGCHLD,
	//	&farg);
	//if (clone_pid < 0) {
	//	error_log("could not clone exec_child\n");
	//	err = 1;
	//	goto cleanup;
	//}

	if (read(syncpipe1[0], buf, 1) < 0) {
		error_log("could not read syncpipe1\n");
		err = 1;
	}
	if (buf[0] != '\0') {
		error_log("cmd exec child indicated failure; exiting...\n");
		err = 1;
	}
	if (err) {
		goto parent_wait;
	}

	//if ( (pasta_pid = clone(fn_child_pasta, clone_stk2+SZ_CLONE_STK, SIGCHLD, &clone_pid)) < 0) {
	//	error_log("could not clone exec_pasta\n");
	//	err = 1;
	//	// risky to goto here; would likely cause a deadlock from waiting on clone_pid
	//}
	cl_args2.flags = CLONE_PIDFD;
	cl_args2.exit_signal = SIGCHLD;
	cl_args2.stack = 0;
	cl_args2.stack_size = 0;
	cl_args2.pidfd = (uint64_t)&pasta_pidfd;
	switch (pasta_pid = clone3(&cl_args2)) {
	case -1:
		error_log("could not clone exec child\n");
		err = 1;
		goto parent_wait;
	case 0:
	       fn_child_pasta(sz_buf, clone_pid);
	       err = 1;
	       goto cleanup;
	default:
		pasta_started = true;
		break;
	}
	if (err) {
		goto parent_wait;
	}

	error_log("wating 5 seconds to get pasta to setup...\n");
	sleep(5);
	if (waitid(P_PIDFD, pasta_pidfd, NULL, WEXITED|WSTOPPED|WNOHANG) != 0) {
		error_log("pasta couldn't start up.\n");
		err = 1;
	}

parent_wait:
	buf[0] = (err) ? 'x' : '\0';
	write(syncpipe2[1], buf, 1);

	free(buf);
	vec_bm_free(&ctx.v_bind_mnts);
	vec_sym_free(&ctx.v_symlinks);
	heap_freed = true;

	// As for pfds array, pfds[0] is always the cmd exec process, and pfds[1] is always 
	// 	the pasta process. This is because the cmd exec process must always start,
	// 	but pasta does not need to start. In that case, we can simply pass n_fds=1
	// 	to poll(2).

	pfd1.fd = clone_pidfd;
	pfd1.events = POLLIN;
	pfds[0] = pfd1;
	n_pfds += 1;

	if (pasta_started) {
		pfd2.fd = pasta_pidfd;
		pfd2.events = POLLIN;
		pfds[1] = pfd2;
		n_pfds += 1;
	}

	c_pfds = n_pfds;

	// wait + assure mutual death if one dies
	while (c_pfds > 0) {
		if ( (poll_res = poll(pfds, n_pfds, -1)) < 0) {
			error_log("error polling\n");
			err = 1;
			break;
		}
		if (pfds[0].revents) {
			// pasta should close by itself due to namespace closing;
			// 	no need to kill pasta
			waitid(P_PIDFD, clone_pidfd, NULL, WEXITED|WSTOPPED);
		}
		if (pasta_started && pfds[1].revents) {
			error_log("pasta exited; exiting...\n");
			waitid(P_PIDFD, pasta_pidfd, NULL, WEXITED|WSTOPPED);
			pidfd_kill(clone_pidfd, SIGTERM);
		}
		c_pfds-=poll_res;
	}
  
	//waitpid(clone_pidfd, &wstatus, __WALL);
	//waitpid(pasta_pid, &wstatus, __WALL);
cleanup:
	close(syncpipe1[0]);
	close(syncpipe1[1]);
	close(syncpipe2[0]);
	close(syncpipe2[1]);

	if (!heap_freed) {
		free(buf);
		vec_bm_free(&ctx.v_bind_mnts);
		vec_sym_free(&ctx.v_symlinks);
		heap_freed = true;
	}

	return err;
}

/** TODO:
 * 1. Command parser
 * 2. Default routing
 * 3. Unveiling
 * 4. Need to wait until pasta sets things if selected?
 */

// Pasta config net
// Pasta config-net doesn't always work - need a new option
// new opts:
// --pasta-config-net	use pasta's --config-net
