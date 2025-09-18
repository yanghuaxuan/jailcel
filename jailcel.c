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

#include <string.h>
#include <stdbool.h>

#include "util.h"


int main(int argc, char* argv[]) {
	// unshare() -> net,user
	// fork(), run pasta
	// fork()
	// \-> As child:
		// unshare() -> ...rest of namespaces
		// drop all capabilities
		// exec cmd

	/** Super rudimentary command line parser state machine */
	struct context ctx = { 0 };
	int err = 0;

	err = parse_args(&ctx, argc, argv);
}

/** TODO:
 * 1. Command parser
 * 2. Pasta
 * 3. Ro
 * 4. Need to wait until pasta sets things if selected?
 */
