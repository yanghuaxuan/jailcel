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

#include "util.h"

#define SZ_CLONE_STK 65536
#define error_log(msg) fprintf(stderr, msg)

struct fn_args {
	uid_t outer_uid;
	uid_t outer_gid;
	int syncpipe[2];
	struct context* ctx;
};

int exec_child(void* arg) {
	struct fn_args* farg = (struct fn_args*)arg;

//	printf("pointer passed to exec_child %p\n", arg);
//	printf("child outer_uid %d\n", farg->outer_gid);

	close(farg->syncpipe[0]);

	if (map_ugid(farg->outer_uid, farg->outer_gid) != 0) {
		error_log("could not map uid_map and gid_map");
		return 1;
	}

	if (write(farg->syncpipe[1], "", 1) != 1) {
		error_log("could not write to syncpipe");
		return 1;
	}
	close(farg->syncpipe[1]);

	execvp(farg->ctx->cmd, farg->ctx->argv);

	error_log("could not exec");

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

	/** Super rudimentary command line parser state machine */
	int pid;
	char* clone_stack;
	uid_t outer_euid, outer_egid;
	struct context ctx = { 0 };
	struct fn_args farg = { 0 };
	int wstatus = 0;
	int err = 0;
	int syncpipe[2];
	char buf[512];

	if ( (outer_euid = geteuid()) == 0) {
		error_log("running as root is not supported!");
		err = 1;
		goto cleanup;
	}
	if ( (outer_egid = getegid()) == 0) {
		error_log("running as root is not supported!");
		err = 1;
		goto cleanup;
	}

	if ( (err = parse_args(&ctx, argc, argv) != 0) ) {
		error_log("invalid arguments");
		err = 1;
		goto cleanup;
	}
	if ( (err = pipe(syncpipe)) < 0 ) {
		error_log("could not create pipe");
		err = 1;
		goto cleanup;
	}

	if ( !(clone_stack = malloc(SZ_CLONE_STK))) {
		error_log("could not allocate memory for clone stack");
		err =1;
		goto cleanup;
	}

	farg.syncpipe[0] = syncpipe[0];
	farg.syncpipe[1] = syncpipe[1];
	farg.outer_uid = outer_euid;
	farg.outer_gid = outer_egid;
	farg.ctx = &ctx;
	//printf("parent farg pointer: %p\n", &farg);

	pid = clone(exec_child, 
		clone_stack+SZ_CLONE_STK, 
		CLONE_NEWCGROUP|CLONE_NEWIPC|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWTIME|CLONE_NEWUSER|CLONE_NEWUTS|SIGCHLD,
		&farg);
	if (pid < 0) {
		error_log("could not clone");
		err = 1;
		goto cleanup;
	}
	waitpid(pid, &wstatus, __WALL);
	//printf("%d\n", (wstatus));
	//printf("%d\n", WTERMSIG(wstatus));

//	switch(pid = fork()) {
//	case -1:
//		error_log("could not fork");
//		err = 1;
//		break;
//	case 0:
//		close(syncpipe[0]);
//
//		if (unshare(CLONE_NEWCGROUP|CLONE_NEWIPC|CLONE_NEWNET|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWTIME|CLONE_NEWUSER|CLONE_NEWUTS) < 0) {
//			error_log("could not unshare");
//			err = 1;
//		}
//		if (map_ugid(outer_euid, outer_egid) != 0) {
//			error_log("could not map uid_map and gid_map");
//			err = 1;
//		}
//
//		if (write(syncpipe[1], "", 1) != 1) {
//			error_log("could not write to syncpipe");
//			err = 1;
//		}
//		close(syncpipe[1]);
//
//		execvp(ctx.cmd, ctx.argv);
//
//		break;
//	default:
//		close(syncpipe[1]);
//
//		// What to do if EOF instead of 1 byte? Just run through anyway so wait is called.
//		if (read(syncpipe[0], buf, 1) < 0) {
//			error_log("could not read syncpipe");
//			err = 1;
//		}
//
//		printf("%d\n", pid);
//		if (waitpid(pid, &wstatus, 0) < 0) {
//			error_log("could not waitpid");
//			err = 1;
//		}
//		if (!WIFEXITED(wstatus)) {
//			error_log("program exited abnormally");
//			err = 1;
//		}
//		if (WEXITSTATUS(wstatus) != 0) {
//			error_log("program exited with non-zero status");
//			err = 1;
//		}
//
//		close(syncpipe[0]);
//		break;
//	}
//
cleanup:
	if (err) {
		return err;
	}
	return 0;
}

/** TODO:
 * 1. Command parser
 * 2. Pasta
 * 3. Ro
 * 4. Need to wait until pasta sets things if selected?
 */
