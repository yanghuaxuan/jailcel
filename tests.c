#include "util.h"

#include <stdbool.h>
#include <string.h>
#include <assert.h>

// Also very rudimentary alert
bool ctx_equals(struct context *ctx1, struct context *ctx2) {
	for(int i = 0; i < MAX_BINDS; i++) {
		for (int j = 0; j < 2; j++) {
			if (ctx1->ro_binds[i][j] == NULL) {
				if (ctx1->ro_binds[i][j] != ctx2->ro_binds[i][j]) {
					return false;
				}
			} else if (strcmp(ctx1->ro_binds[i][j], ctx2->ro_binds[i][j]) != 0) {
				return false;
			}
		}
	}
	for(int i = 0; i < MAX_BINDS; i++) {
		for (int j = 0; j < 2; j++) {
			if (ctx1->binds[i][j] == NULL) {
				if (ctx1->binds[i][j] != ctx2->binds[i][j]) {
					return false;
				}
			} else if (strcmp(ctx1->binds[i][j], ctx2->binds[i][j]) != 0) {
				return false;
			}
		}
	}
	if (strcmp(ctx1->cmd, ctx2->cmd) != 0) {
		return false;		
	}
	if (ctx1->pasta_up != ctx2->pasta_up) {
		return false;
	}

	return true;
}

int main(void) {
	//char* targv1 = { "jailcel", "--ro-bind", "hey", "yes", "--bind", "you", "too", "--net-pasta", "--ro-bind", "one", "two", "yes" };
	int err = 0;

	// "normal" usage
	struct context test1_expected_ctx = {
		{{"hey", "yes"}, {"one", "two"}},
		{{"you", "too"}},
		"yes",
		true
	};
	struct context test1_ctx = {0};
	char* test1_argv[] = {"jailcel", "--ro-bind", "hey", "yes", "--bind", "you", "too", "--net-pasta", "--ro-bind", "one", "two", "yes"};
	err = parse_args(&test1_ctx, 12, test1_argv);
	assert(err == 0);
	assert(ctx_equals(&test1_ctx, &test1_expected_ctx));

	// invalid case
	struct context test2_ctx = {0};
	char* test2_argv[] = {"jailcel", "--ro-bind", "hey", };
	err = parse_args(&test2_ctx, 12, test2_argv);
	assert(err != 0);

	// no opts (technically should never work in real usage, this is just for testing arg parsing)
	struct context test3_expected_ctx = {
		{},
		{},
		"yes",
		false
	};
	struct context test3_ctx = {0};
	char* test3_argv[] = {"jailcel", "yes"};
	err = parse_args(&test3_ctx, 2, test3_argv);
	assert(err == 0);
	assert(ctx_equals(&test3_ctx, &test3_expected_ctx));

	// completely empty
	struct context test4_ctx = {0};
	char* test4_argv[] = {"jailcel" };
	err = parse_args(&test4_ctx, 1, test4_argv);
	assert(err != 0);
}
