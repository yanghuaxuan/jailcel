#ifndef __UNVEIL_H__
#define __UNVEIL_H__

#include <stdlib.h>
#include <stdbool.h>

struct bind_mnt {
	const char* bind_src;
	const char* bind_dst;
	bool ro;
};

// To be ran immediately after unsharing mount and user namespace, where the mounts are
//	copied from parent namespace, and we are fully privileged in the new user-
//	namespace. Creates a new root with tmpfs, and pivots root to use said temporary
//	root. Before pivoting, also create bind mount(s) from bind_src to bind_dst, 
//	enforcing MS_RDONLY if ro is set.
//
//	Note: bind_src is an absolute path from the parent namespace root.
//
//	Returns 0 on success, and non-zero otherwise
int unveil(char* buf, size_t sz_buf, struct bind_mnt binds[], size_t n_binds);

#endif
