#ifndef _UTIL_H
#define _UTIL_H

#include <unistd.h>
#include <stdbool.h>
#include <sys/types.h>

#define MAX_BINDS 64

struct context  {
	const char* ro_binds[MAX_BINDS][2];
	const char* binds[MAX_BINDS][2];
	const char* cmd;	// command that'll be ran after unsharing namespaces, and dropping all caps
	const char* const* argv;		// TODO: args not actually supported yet. For now, we just supply the required first arg
	bool pasta_up;
};

int parse_args(struct context* ctx, int argc, const char* const argv[]);

int map_ugid(char* buf, size_t sz_buf, uid_t outer_uid, gid_t outer_gid);

#endif
