#ifndef _UTIL_H
#define _UTIL_H
#endif

#include <stdbool.h>

#define MAX_BINDS 64

struct context  {
	const char* ro_binds[MAX_BINDS][2];
	const char* binds[MAX_BINDS][2];
	const char* cmd;	// command that'll be ran after unsharing namespaces, and dropping all caps
	char*const* argv;		// TODO: args not actually supported yet. For now, we just supply the required first arg
	bool pasta_up;
};

int parse_args(struct context* ctx, int argc, char* argv[]);

int map_ugid();
