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
#include <sched.h>
#include <stdlib.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/capability.h>

#include "util.h"

#define SZ_CLONE_STK 65536
#define SZ_DUMMYBUF 512 // size of stack dummy buffer to be used and abused

#define error_log(...) fprintf(stderr, __VA_ARGS__)

struct child_exec_args {
	uid_t outer_uid;
	uid_t outer_gid;
	int syncpipe[2];	/* wait for child to prepare namespace */
	int waitpipe[2];	/* wait for parent to do additional configurations before dropping all capabilities and exec'ing cmd */
					/* both pipes send '\0' to indicate success,  anything else indicates an error */
	struct context* ctx;
};

int fn_child_exec(void* arg) {
	struct child_exec_args* farg = (struct child_exec_args*)arg;
	char buf[SZ_DUMMYBUF] = { 0 };
	int err = 0;

//	printf("pointer passed to fn_child_exec %p\n", arg);
//	printf("child outer_uid %d\n", farg->outer_gid);

	//// for child, we write to syncpipe, and read waitpipe

	if (map_ugid(farg->outer_uid, farg->outer_gid) != 0) {
		error_log("could not map uid_map and gid_map\n");
		err = 1;
	}
	buf[0] = (err) ? 'x' : '\0';
	if (write(farg->syncpipe[1], buf, 1) != 1) {
		error_log("could not write to syncpipe\n");
		err = 1;
	}
	if (err) {
		goto cleanup;
	}

	// wait for additional configuration from parent
	if (read(farg->waitpipe[0], buf, 1) != 1) {
		error_log("could not read waitpipe\n");
		goto cleanup;
	}
	if (buf[0] != '\0') {
		error_log("received non-OK wait from parent, child_exec exiting...\n");
		goto cleanup;
	}

	// TODO: Drop all privileges before execing + Unveil
	// Also do some additional stuff before dropping (i.e. routing)

	if (cap_set_mode(CAP_MODE_NOPRIV)) {
		error_log("couldn't set mode\n");
		goto cleanup;
	}
	execvp(farg->ctx->cmd, farg->ctx->argv);
	error_log("could not exec: %s\n", strerror(errno));
cleanup:
	close(farg->syncpipe[0]);
	close(farg->syncpipe[1]);
	close(farg->waitpipe[0]);
	close(farg->waitpipe[1]);

	return err;
}

int fn_child_pasta(void* args) {
	// args is pointer to clone_pid (int)
	char buf[SZ_DUMMYBUF];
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

	snprintf(buf, SZ_DUMMYBUF, "%d", *(int*)args);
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

	uid_t outer_euid, outer_egid;
	char buf[SZ_DUMMYBUF] = { 0 };
	char clone_stk1[SZ_CLONE_STK] = { 0 };
	char clone_stk2[SZ_CLONE_STK] = { 0 };
	struct context ctx = { 0 };
	struct child_exec_args farg = { 0 };
	int clone_pid = 0; 
	int pasta_pid = 0;
	int wstatus = 0;
	int err = 0;
	int syncpipe[2] = { -1, -1 };
	int waitpipe[2] = { -1, -1 };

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
	if ( ((err = pipe2(syncpipe, O_CLOEXEC)) < 0) || (err = pipe2(waitpipe, O_CLOEXEC) < 0)) {
		error_log("could not create pipes\n");
		return 1;
	}

	farg.syncpipe[0] = syncpipe[0];
	farg.syncpipe[1] = syncpipe[1];
	farg.waitpipe[0] = waitpipe[0];
	farg.waitpipe[1] = waitpipe[1];
	farg.outer_uid = outer_euid;
	farg.outer_gid = outer_egid;
	farg.ctx = &ctx;
	//printf("parent farg pointer: %p\n", &farg);

	clone_pid = clone(fn_child_exec, 
		clone_stk1+SZ_CLONE_STK, 
		CLONE_NEWCGROUP|CLONE_NEWIPC|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWTIME|CLONE_NEWUSER|CLONE_NEWUTS|SIGCHLD,
		&farg);
	if (clone_pid < 0) {
		error_log("could not clone exec_child\n");
		err = 1;
		goto cleanup;
	}

	if (read(syncpipe[0], buf, 1) < 0) {
		error_log("could not read syncpipe\n");
		err = 1;
	}
	if (buf[0] != '\0') {
		err = 1;
	}

	if ( (pasta_pid = clone(fn_child_pasta, clone_stk2+SZ_CLONE_STK, SIGCHLD, &clone_pid)) < 0) {
		error_log("could not clone exec_pasta\n");
		err = 1;
		// risky to goto here; would likely cause a deadlock from waiting on clone_pid
	}

	printf("wating 5 seconds to get pasta to setup...\n");
	sleep(5);
	if (waitpid(pasta_pid, 0, WNOHANG|__WALL) != 0) {
		error_log("pasta couldn't start up.\n");
		err = 1;
	}
	if (err) {
		goto cleanup;
	}

cleanup:
	buf[0] = (err) ? 'x' : '\0';
	write(waitpipe[1], buf, 1);

	waitpid(clone_pid, &wstatus, __WALL);
	waitpid(pasta_pid, &wstatus, __WALL);
	close(syncpipe[0]);
	close(syncpipe[1]);
	close(waitpipe[0]);
	close(waitpipe[1]);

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
