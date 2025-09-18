#ifndef _UTIL_H
#define _UTIL_H
#endif

#include <stdbool.h>

#define MAX_BINDS 64

struct context  {
	char* ro_binds[MAX_BINDS][2];
	char* binds[MAX_BINDS][2];
	char* cmd;	// command that'll be ran after unsharing namespaces, and dropping all caps
	bool pasta_up;
};

int parse_args(struct context* ctx, int argc, char* argv[]);

//const char* opts[] = { "bind", "ro-bind", "net-pasta", NULL };
//
//enum parse_args_state {
//	IDLE = -1,
//	BIND = 0,
//	RO_BIND = 1,
//	NET_PASTA = 2,
//};

