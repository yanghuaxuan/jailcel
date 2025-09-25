#define _GNU_SOURCE
#include <sys/stat.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mount.h>

#include "unveil.h"
#include "xsnprintf.h"
#include "syscalls.h"

// Must be somewhere that already exists in the parent namespace
#define TMP_MNT_POINT "/tmp"
#define OLDROOT "oldroot"
#define LSEEK_OLDROOT sizeof(OLDROOT) /* Seek '/oldroot', excluding NULL string.
				       * Note: +1 from '/', -1 from '\0', thus
				       * canceling each other out
				       */

#define NULL_GUARD(...) __VA_ARGS__, NULL 
static const char* bind_devices[] = { NULL_GUARD("random", "urandom", "tty", "zero", "full", "null") };
static const char* top_level_root_dirs[] = { NULL_GUARD("/bin", "/var", "/opt", "/tmp", "/proc", "/usr", "/dev") };
static const char* dev_dirs[] = { NULL_GUARD("/dev/mqueue", "/dev/pts", "/dev/shm") };

// Create directories specified by NULL-terminated array dirs, all with the same mode.
// 	Bails at the first unsuccessful mkdir() call.
// 	Return 0 if success. Return non-zero otherwise.
static int mkdirs(const char* dirs[], mode_t mode) {
	int i;

	for (i = 0; dirs[i] != NULL; i++) {
		 if (mkdir(dirs[i], mode) < 0) {
			return -1;
		}
	}

	return 0;
}

// creat() file at dest + possibly recursively creating required subdirectories as well, then
// 	creates a bind mount from src to dest
// 	Return 0 if success. Return non-zero otherwise.
static int create_then_bind_mount(const char* src, const char* dst, unsigned long extra_bindmnt_flags) {
	int err = 0;
	struct stat sb;
	int fd = 0;
	int flags;

	stat(src, &sb);
	if (S_ISDIR(sb.st_mode)) {
		err = mkdir(dst, 0755);
	} else {
		err = ((fd = creat(dst, 0755)) < 0);
		close(fd);
	}
	if (err) {
		return -err;
	}
	flags = MS_BIND|MS_REC;
	flags |= extra_bindmnt_flags;
	if ( mount(src, dst, NULL, flags, NULL) < 0) {
		return -1;
	}

	return 0;
}

#define GUARD(FN) if ((FN) != 0) { err = 1; goto cleanup; }
int unveil(char* buf, size_t sz_buf, struct bind_mnt* binds, size_t n_binds) {
	int fd = -1;
	int err = 0;
	int flags = 0;
	int i;

	GUARD( mount("tmpjail", TMP_MNT_POINT, "tmpfs", MS_NOSUID, NULL) )

	GUARD( chdir(TMP_MNT_POINT) )
	GUARD( mkdir(OLDROOT, 0755) )
	GUARD( pivot_root(TMP_MNT_POINT, OLDROOT) )
	// Don't propagate mount events in parent root
	GUARD( mount("oldroot", "oldroot", NULL, MS_PRIVATE|MS_REC, NULL) )

	GUARD( mkdirs(top_level_root_dirs, 0755) )

	GUARD( mount("procfs", "/proc", "proc", MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL) )
	GUARD( mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID|MS_NODEV, NULL) )

	for (i = 0; bind_devices[i] != NULL; i++) {
		GUARD( xsnprintf(buf, sz_buf, "/%s/dev/%s", OLDROOT, bind_devices[i]) )
		GUARD ( fd = creat(buf+LSEEK_OLDROOT, 0755) )
		close(fd);
		GUARD( mount(buf, buf+LSEEK_OLDROOT, NULL, MS_BIND, NULL) )
	}
	GUARD( mkdirs(dev_dirs, 0755) )
	GUARD( mount("mqueue", "/dev/mqueue", "mqueue", MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL) )
	GUARD( mount("devpts", "/dev/pts", "devpts", MS_NOSUID|MS_NOEXEC, NULL) )
	GUARD( mount("tmpfs_shm", "/dev/shm", "tmpfs", MS_NOSUID|MS_NOEXEC|MS_NODEV, NULL) )

	for (i = 0; i < n_binds; i++) {
		GUARD( xsnprintf(buf, sz_buf, "/oldroot%s", binds[i].bind_src) );
		flags = (binds[i].ro ? MS_RDONLY : 0);
		create_then_bind_mount(buf, binds[i].bind_dst, flags);
	}

	GUARD( umount2("oldroot", MNT_DETACH) )
	GUARD( rmdir("/oldroot") )

cleanup:
	close(fd);

	return -err;
}
