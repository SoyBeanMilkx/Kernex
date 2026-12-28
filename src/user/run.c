#include "user.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern const char __kx_embedded_mod_name[];
extern const uint8_t __kx_embedded_ko_gz[];
extern const size_t __kx_embedded_ko_gz_len;

KX_WEAK const kx_app_main_fn_t __kx_app_main = NULL;
KX_WEAK const kx_app_exit_fn_t __kx_app_exit = NULL;

static struct kx_run_state g_run;
static int g_atexit_registered = 0;

const char *kx_app_module_name(void) {
	return __kx_embedded_mod_name;
}

static void run_app_exit_once(void) {
	if (!g_run.app_started || !g_run.ops.app_exit)
		return;
	if (__sync_lock_test_and_set(&g_run.app_exited, 1) != 0)
		return;
	g_run.ops.app_exit();
}

static int unload_ko_once(void) {
	if (!g_run.ko_loaded || g_run.keep_ko)
		return 0;
	if (__sync_lock_test_and_set(&g_run.ko_unloaded, 1) != 0)
		return g_run.unload_rc;

	int rc = g_run.ops.unload_ko(__kx_embedded_mod_name, &g_run.load_opts);
	g_run.ko_loaded = 0;
	g_run.unload_rc = rc;
	if (rc != 0) {
		fprintf(stderr, "[cortex] unload '%s' failed: %d (%s)\n", __kx_embedded_mod_name,
			rc, strerror(-rc));
	} else if (!g_run.ops.app_main) {
		printf("[cortex] unloaded '%s'\n", __kx_embedded_mod_name);
	}
	return rc;
}

static int finish_run(void) {
	run_app_exit_once();
	return unload_ko_once();
}

static void atexit_cleanup(void) {
	int rc = finish_run();
	if (rc != 0 && g_run.ops.install_handlers) {
		fflush(NULL);
		_exit(1);
	}
}

static void on_signal(int sig) {
	if (!g_run.ops.app_main && !g_run.stop_requested) {
		g_run.stop_requested = 1;
		return;
	}

	run_app_exit_once();
	if (g_run.ko_loaded && !g_run.keep_ko &&
		__sync_lock_test_and_set(&g_run.ko_unloaded, 1) == 0) {
#if defined(__linux__)
		(void)syscall(__NR_delete_module, __kx_embedded_mod_name, O_NONBLOCK);
#endif
		g_run.ko_loaded = 0;
	}
	_exit(128 + sig);
}

static void install_lifecycle_handlers(void) {
	if (!g_atexit_registered) {
		atexit(atexit_cleanup);
		g_atexit_registered = 1;
	}
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);
}

int kx_run_with_ops(int argc, char **argv, const struct kx_run_ops *ops) {
	if (!ops || !ops->load_gz || !ops->unload_ko || !ops->print_status)
		return 1;

	memset(&g_run, 0, sizeof(g_run));
	g_run.ops = *ops;

	int pure_module = (g_run.ops.app_main == NULL);
	int exit_code = 0;

	char **app_argv = (char **)calloc((size_t)argc + 1U, sizeof(char *));
	if (!app_argv)
		return 1;

	struct kx_cli_args cli;
	memset(&cli, 0, sizeof(cli));
	cli.app_argv = app_argv;

	const char *bad_arg = NULL;
	if (kx_cli_parse(argc, argv, pure_module, &cli, &bad_arg) != 0) {
		fprintf(stderr, "[cortex] invalid or conflicting option: '%s' (try '%s %shelp')\n",
			bad_arg ? bad_arg : "", argv[0], pure_module ? "--" : "--kx-");
		exit_code = 2;
		goto out;
	}

	g_run.load_opts = cli.load_opts;
	g_run.keep_ko = cli.keep_ko;

	switch (cli.action) {
	case KX_ACTION_HELP:
		kx_cli_print_help(argv[0], __kx_embedded_mod_name, pure_module);
		goto out;
	case KX_ACTION_STATUS:
		exit_code = (g_run.ops.print_status(0) == 0) ? 0 : 1;
		goto out;
	case KX_ACTION_UNLOAD: {
		int rc = g_run.ops.unload_ko(__kx_embedded_mod_name, &g_run.load_opts);
		if (rc != 0)
			fprintf(stderr, "[cortex] unload '%s' failed: %d (%s)\n",
				__kx_embedded_mod_name, rc, strerror(-rc));
		exit_code = (rc == 0) ? 0 : 1;
		goto out;
	}
	case KX_ACTION_RUN:
		break;
	}

	int rc = g_run.ops.load_gz(__kx_embedded_ko_gz, __kx_embedded_ko_gz_len, &g_run.load_opts);
	if (rc == -EEXIST) {
		if (pure_module) {
			printf("[cortex] '%s' is already loaded (run '%s --unload' to remove)\n",
				__kx_embedded_mod_name, argv[0]);
			goto out;
		}
		g_run.keep_ko = 1;
	} else if (rc != 0) {
		fprintf(stderr, "[cortex] load '%s' failed: %d (%s)\n", __kx_embedded_mod_name, rc,
			strerror(-rc));
		exit_code = 1;
		goto out;
	} else {
		g_run.ko_loaded = 1;
	}

	if (g_run.ops.install_handlers)
		install_lifecycle_handlers();

	int app_rc = 0;
	if (g_run.ops.app_main) {
		g_run.app_started = 1;
		app_rc = g_run.ops.app_main(cli.app_argc, cli.app_argv);
	} else if (g_run.keep_ko) {
		printf("[cortex] loaded '%s' (resident; run '%s --unload' to remove)\n",
			__kx_embedded_mod_name, argv[0]);
	} else {
		printf("[cortex] loaded '%s' (press Ctrl+C to unload)\n", __kx_embedded_mod_name);
		fflush(stdout);
		while (!g_run.stop_requested)
			pause();
	}

	int unload_rc = finish_run();
	exit_code = (app_rc != 0) ? app_rc : ((unload_rc == 0) ? 0 : 1);

out:
	free(app_argv);
	return exit_code;
}

int kx_cortex_main(int argc, char **argv) {
	struct kx_run_ops ops = {
		.load_gz = kx_user_load_ko_gz,
		.unload_ko = kx_user_unload_ko,
		.print_status = kx_user_print_status,
		.app_main = __kx_app_main,
		.app_exit = __kx_app_exit,
		.install_handlers = 1,
	};
	return kx_run_with_ops(argc, argv, &ops);
}

#ifndef KX_HOST_TEST
int main(int argc, char **argv) {
	return kx_cortex_main(argc, argv);
}
#endif
