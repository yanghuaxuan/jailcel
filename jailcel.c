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
#include <asm/termbits.h>
#include <sys/ioctl.h>
#include <errno.h>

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

//	printf("pointer passed to fn_child_exec %p\n", arg);
//	printf("child outer_uid %d\n", farg->outer_gid);

	// for child, we write to syncpipe, and read waitpipe
	close(farg->syncpipe[0]);
	close(farg->waitpipe[1]);

	if (map_ugid(farg->outer_uid, farg->outer_gid) != 0) {
		error_log("could not map uid_map and gid_map");
		buf[0] = 'x';
	} else {
		buf[0] = '\0';
	}

	if (write(farg->syncpipe[1], buf, 1) != 1) {
		error_log("could not write to syncpipe");
		goto cleanup;
	}
	if (buf[0] != '\0') {
		goto cleanup;
	}

	// wait for additional configuration from parent
	if (read(farg->waitpipe[0], buf, 1) != 1) {
		error_log("could not read waitpipe");
		goto cleanup;
	}
	if (buf[0] != '\0') {
		error_log("received non-OK sync from parent, exiting...");
		goto cleanup;
	}

	// TODO: Drop all privileges before execing + Unveil

	//printf("slkdfdfsdf: %s\n", farg->ctx->cmd);
	execvp(farg->ctx->cmd, farg->ctx->argv);
	error_log("could not exec: %s\n", strerror(errno));
cleanup:
	close(farg->syncpipe[1]);
	close(farg->waitpipe[0]);

	return 1;
}

int fn_child_pasta(void* args) {
	// args is pointer to clone_pid (int)
	char buf[SZ_DUMMYBUF];
	int nullfd;

	// honestly these should never error out in a normal GNU/Linux system; not error logging these
	if (setpgid(0, 0) < 0) {
		error_log("i was wrong");
		return 1;
	}
	if ( (nullfd = open("/dev/null", O_RDWR|O_CLOEXEC)) < 0) {
		error_log("i was wrong");
		return 1;
	}

	dup2(nullfd, 0);
	dup2(nullfd, 1);
	dup2(nullfd, 2);

	snprintf(buf, SZ_DUMMYBUF, "%d", *(int*)args);
	/** TODO: Consider clearing environment? */
	execlp("pasta", "pasta", "-f", "-i", "wg0", "--outbound-if4", "wg0", "--config-net", buf, (char*)NULL);
	error_log("could not exec pasta");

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

	int clone_pid, pasta_pid;
	uid_t outer_euid, outer_egid;
	char buf[SZ_DUMMYBUF] = { 0 };
	char clone_stk1[SZ_CLONE_STK] = { 0 };
	char clone_stk2[SZ_CLONE_STK] = { 0 };
	struct context ctx = { 0 };
	struct child_exec_args farg = { 0 };
	int wstatus = 0;
	int err = 0;
	int syncpipe[2];
	int waitpipe[2];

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
	if ( ((err = pipe2(syncpipe, O_CLOEXEC)) < 0) || (err = pipe2(waitpipe, O_CLOEXEC) < 0)) {
		error_log("could not create pipes");
		err = 1;
		goto cleanup;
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
	close(syncpipe[1]); // don't need write end in parent
	if (clone_pid < 0) {
		error_log("could not clone exec_child");
		err = 1;
	}

	if (read(syncpipe[0], buf, 1) < 0) {
		error_log("could not read syncpipe");
		err = 1;
	}
	if (buf[0] != '\0') {
		err = 1;
	}
	close(syncpipe[0]);

	if ( (pasta_pid = clone(fn_child_pasta, clone_stk2+SZ_CLONE_STK, SIGCHLD, &clone_pid)) < 0) {
		error_log("could not clone exec_pasta");
		err = 1;
		goto cleanup;
	}

	printf("wating 5 seconds to get pasta to setup...\n");
	sleep(5);
	if (waitpid(pasta_pid, 0, WNOHANG) != 0) {
		error_log("pasta couldn't start up. exiting...");
		err = 1;
	}
	buf[0] = (err) ? 'x' : '\0';
	write(waitpipe[1], buf, 1);

	waitpid(clone_pid, &wstatus, __WCLONE);
	waitpid(pasta_pid, &wstatus, __WCLONE);

//	switch(pasta_pid = fork()) {
//	case -1:
//		error_log("could not fork");
//		err = 1;
//	case 0:
//		int nullfd;
//		int ttyfd;
//		// pasta doesn't need these
//		close(waitpipe[0]);
//		close(waitpipe[1]);
//
//		// run in background
//		if (setpgid(0, 0) < 0) {
//			err = 1;
//		}
//
//		if ( (nullfd = open("/dev/null", O_RDWR)) < 0) {
//			err = 1;
//			break;
//		}
//		if ( (ttyfd = open("/dev/tty", O_RDWR)) < 0) {
//			err = 1;
//			break;
//		}
//
//		dup2(nullfd, 0);
//		dup2(nullfd, 1);
//		dup2(nullfd, 2);
//
//		snprintf(buf, SZ_DUMMYBUF, "%d", clone_pid);
//		/** TODO: Consider clearing environment? */
//		execlp("pasta", "pasta", "-f", "-i", "wg0", "--outbound-if4", "wg0", "--config-net", buf, (char*)NULL);
//		error_log("could not exec pasta");
//		err = 1;
//		break;
//	default:
//		printf("wating 5 seconds to get pasta to setup...\n");
//		sleep(5);
//		if (waitpid(pasta_pid, 0, WNOHANG) != 0) {
//			error_log("pasta couldn't start up. exiting...");
//			err = 1;
//			break;
//		}
//		write(waitpipe[1], "", 1);
//		waitpid(clone_pid, &wstatus, __WCLONE);
//		break;
//	}

	//write()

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
	return err;
}

/** TODO:
 * 1. Command parser
 * 2. Pasta
 * 3. Ro
 * 4. Need to wait until pasta sets things if selected?
 */

// Pasta config net
// Pasta config-net doesn't always work - need a new option
// new opts:
// --pasta-config-net	use pasta's --config-net
