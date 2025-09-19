#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#include "util.h"

#define INNER_UGID 1000
#define SZ_SMOLBUF 64

static char* child_argv[] = { "replace_me", NULL };

static const char* opts[] = { "bind", "ro-bind", "net-pasta", NULL };
enum parse_args_state {
	IDLE = -1,
	BIND = 0,
	RO_BIND = 1,
	NET_PASTA = 2,
};

/** Super rudimentary command line parser */
// jailcel --hey --yes ok
int parse_args(struct context* ctx, int argc, char* argv[]) {
	int err = 0;
	int state = IDLE;
	int n_optargs = 0;
	int n_robinds = 0;
	int n_binds = 0;
	int i, j;

	j = 0;
	i = 1; // argv[0] is the name of the command itself
	while ( err == 0 && i < argc ) {
		switch(state) {
		case IDLE:
			n_optargs = 0;
			if (strncmp("--", argv[i], 2) != 0) {
				// assume last argv is the command to run
				if (i == argc-1) { 
					ctx->cmd = argv[i]; 
					// TODO: Replace this
					ctx->argv = child_argv;
					ctx->argv[0] = argv[i];
					i++;
				} 
				else { err = 1; }

				break;
			}
			for (j = 0; opts[j] != NULL; j++) {
				state = (strcmp(opts[j], argv[i]+2) == 0) ? j : state;
			}
			break;
		case BIND:
			if (n_binds > MAX_BINDS) {
				err = 1;
				break;
			}
			if (n_optargs >= 1) {
				//ctx->binds[n_optargs-1][n_binds] = argv[i];
				ctx->binds[n_binds][n_optargs-1] = argv[i];
			}
			if (n_optargs >= 2) {
				state = IDLE;
				n_binds++;
			}
			n_optargs++;
			i++;
			break;
		case RO_BIND:
			if (n_robinds > MAX_BINDS) {
				err = 1;
				break;
			}
			if (n_optargs >= 1) {
				//ctx->ro_binds[n_optargs-1][n_robinds] = argv[i];
				ctx->ro_binds[n_robinds][n_optargs-1] = argv[i];
			}
			if (n_optargs >= 2) {
				state = IDLE;
				n_robinds++;
			}
			n_optargs++;
			i++;
			break;
		case NET_PASTA:
			ctx->pasta_up = true;
			state = IDLE;
			i++;
			break;
		default:
			break;
		}
	}
	// mandate that cmds must be set
	if (ctx->cmd == NULL) {
		err = 1;
	}

	return err;
}

// Create 1:1 uid and gid mapping inside new user namespace, with the inner uid/gid set to INNER_UGID
int map_ugid(uid_t outer_uid, uid_t outer_gid) {
	int fd;
	char buf[SZ_SMOLBUF];
	int err = 0;

	if ( (fd = open("/proc/self/uid_map", O_WRONLY)) < 0) {
		err = 1;
		goto cleanup;
	}
	snprintf(buf, SZ_SMOLBUF, "%d %d %d", outer_uid, INNER_UGID, 1);
	if (write(fd, buf, SZ_SMOLBUF) < 0) {
		err = 1;
	}
	close(fd);

	if ( (fd = open("/proc/self/setgroups", O_WRONLY)) < 0) {
		err = 1;
		goto cleanup;
	}
	snprintf(buf, SZ_SMOLBUF, "deny");
	if (write(fd, buf, 5) < 0) {
		err = 1;
	}
	close(fd);

	if ( (fd = open("/proc/self/gid_map", O_WRONLY)) < 0) {
		err = 1;
		goto cleanup;
	}
	snprintf(buf, SZ_SMOLBUF, "%d %d %d", outer_gid, INNER_UGID, 1);
	if (write(fd, buf, SZ_SMOLBUF) < 0) {
		err = 1;
	}
	close(fd);

cleanup:
	return err;
} 
