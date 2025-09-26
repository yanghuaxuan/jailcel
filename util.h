#ifndef _UTIL_H
#define _UTIL_H

#include <unistd.h>
#include <stdbool.h>
#include <sys/types.h>

struct bind_mnt {
	const char* bind_src;
	const char* bind_dst;
	bool ro;
};
struct vec_bind_mnts {
	struct bind_mnt* binds;
	size_t n_binds;
	size_t max;
};
int vec_bm_push(struct vec_bind_mnts* vbm, struct bind_mnt bm);
void vec_bm_free(struct vec_bind_mnts* vbm);

struct symlink {
	const char* target;
	const char* linkpath;
};
struct vec_symlinks {
	struct symlink* symlinks;
	size_t n_symlinks;
	size_t max;
};
int vec_sym_push(struct vec_symlinks* vsl, struct symlink);
void vec_sym_free(struct vec_symlinks* vsl);

struct context  {
	//const char* ro_binds[MAX_BINDS][2];
	//const char* binds[MAX_BINDS][2];
	struct vec_bind_mnts v_bind_mnts;
	struct vec_symlinks v_symlinks;
	const char* cmd;	// command that'll be ran after unsharing namespaces, and dropping all caps
	const char* const* argv;		// TODO: args not actually supported yet. For now, we just supply the required first arg
	bool pasta_up;
};

int parse_args(struct context* ctx, int argc, const char* const argv[]);

int map_ugid(char* buf, size_t sz_buf, uid_t outer_uid, gid_t outer_gid);

#endif
