/** 
 * jailcel - simple sandbox for potentially insecure applications via isolation
 *
 * Usage:
 * jailcel [OPTIONS] cmd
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
#include <sys/wait.h>
#include <sys/types.h>
#include <sched.h>
#include <stdlib.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/capability.h>
#include <stdint.h>
#include <poll.h>

#include "util.h"

#define SZ_CLONE_STK 65536
#define SZ_DUMMYBUF 1024 // size of stack dummy buffer to be used and abused

#define error_log(...) fprintf(stderr, __VA_ARGS__)

int fn_child_exec(int syncpipe1[2], int syncpipe2[2], 
		uid_t outer_uid, uid_t outer_gid,
		struct context* ctx)
{
	char buf[SZ_DUMMYBUF] = { 0 };
	int err = 0;

//	printf("pointer passed to fn_child_exec %p\n", arg);
//	printf("child outer_uid %d\n", farg->outer_gid);

	//// for child, we write to syncpipe1, and read syncpipe2

	if (map_ugid(outer_uid, outer_gid) != 0) {
		error_log("could not map uid_map and gid_map\n");
		err = 1;
		// wait until write to return
	}
	buf[0] = (err) ? 'x' : '\0';
	if (write(syncpipe1[1], buf, 1) != 1) {
		error_log("could not write to syncpipe1\n");
		err = 1;
	}
	if (err) {
		return 1;
	}

	// wait for additional configuration from parent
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
	execvp(ctx->cmd, ctx->argv);
	error_log("could not exec: %s\n", strerror(errno));

	return 1;
}

int fn_child_pasta(int clone_pid) {
	// TODO: ideally, we want to pass in clone_pidfd instead of just pid
	// args is pointer to clone_pid (int)
	char buf[SZ_DUMMYBUF] = { 0 };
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

	snprintf(buf, SZ_DUMMYBUF, "%d", clone_pid);
	/** TODO: Consider clearing environment? */
	execlp("pasta", "pasta", "-f", "-i", "wg0", "--outbound-if4", "wg0", "--config-net", buf, (char*)NULL);
	error_log("could not exec pasta\n");

	return 1;
}

int main(int argc, char* argv[]) {
	// unshare() -> net,user
	// fork(), run pasta
	// fork()
	// \-> As child:
		// unshare() -> ...rest of namespaces
		// drop all capabilities
		// exec cmd

	char buf[SZ_DUMMYBUF] = { 0 };
	//char clone_stk1[SZ_CLONE_STK] = { 0 };
	//char clone_stk2[SZ_CLONE_STK] = { 0 };
	struct context ctx = { 0 };
	//struct child_exec_args farg = { 0 };
	int wstatus = 0;
	int err = 0;
	struct clone_args cl_args1 = { 0 };
	struct clone_args cl_args2 = { 0 };
	int syncpipe1[2] = { -1, -1 };
	int syncpipe2[2] = { -1, -1 };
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
	int c_pfds, n_pfds;

	c_pfds = n_pfds = 2;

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
	 case 0:
		fn_child_exec(syncpipe1, syncpipe2, outer_euid, outer_egid, &ctx);
		err = 1;
		goto cleanup;
	 default:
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
		err = 1;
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
	case 0:
	       fn_child_pasta(clone_pid);
	       err = 1;
	       goto cleanup;
	default:
	}

	printf("wating 5 seconds to get pasta to setup...\n");
	sleep(5);
	if (waitid(P_PIDFD, pasta_pidfd, NULL, WEXITED|WSTOPPED|WNOHANG) != 0) {
		error_log("pasta couldn't start up.\n");
		err = 1;
	}
	if (err) {
		goto cleanup;
	}

cleanup:
	buf[0] = (err) ? 'x' : '\0';
	write(syncpipe2[1], buf, 1);

	pfd1.fd = clone_pidfd;
	pfd2.fd = pasta_pidfd;
	pfd1.events = pfd2.events = POLLIN;

	pfds[0] = pfd1;
	pfds[1] = pfd2;

	// wait + assure mutual death if one dies
	while (c_pfds > 0) {
		if ( (poll_res = poll(pfds, n_pfds, -1)) < 0) {
			error_log("error polling\n");
			err = 1;
			break;
		}
		if (pfd1.revents & POLLIN) {
			// pasta should close by itself
			waitid(P_PIDFD, clone_pidfd, NULL, WEXITED|WSTOPPED);
		}
		if (pfd2.revents & POLLIN) {
			error_log("pasta exited; exiting...\n");
			waitid(P_PIDFD, pasta_pidfd, NULL, WEXITED|WSTOPPED);
			pidfd_kill(clone_pidfd, SIGHUP);
		}
		c_pfds-=poll_res;
	}
  
	//waitpid(clone_pidfd, &wstatus, __WALL);
	//waitpid(pasta_pid, &wstatus, __WALL);

	close(syncpipe1[0]);
	close(syncpipe1[1]);
	close(syncpipe2[0]);
	close(syncpipe2[1]);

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
