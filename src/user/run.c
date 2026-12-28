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

static volatile sig_atomic_t g_loaded = 0;
static volatile sig_atomic_t g_keep_ko = 0;
static volatile sig_atomic_t g_cleaned_up = 0;
static volatile sig_atomic_t g_stop_requested = 0;
static volatile sig_atomic_t g_unload_rc = 0;
static struct kx_load_opts g_load_opts;
static struct kx_run_ops g_ops;

const char *kx_app_module_name(void) {
	return __kx_embedded_mod_name;
}

static int cleanup_module(void) {
	if (!g_loaded || g_keep_ko)
		return 0;
	if (__sync_lock_test_and_set(&g_cleaned_up, 1) != 0)
		return (int)g_unload_rc;

	if (g_ops.app_exit)
		g_ops.app_exit();

	int rc = g_ops.unload_ko(__kx_embedded_mod_name, &g_load_opts);
	g_loaded = 0;
	g_unload_rc = rc;
	if (rc != 0) {
		fprintf(stderr, "[cortex] unload '%s' failed: %d (%s)\n", __kx_embedded_mod_name,
			rc, strerror(-rc));
	} else if (!g_ops.app_main) {
		printf("[cortex] unloaded '%s'\n", __kx_embedded_mod_name);
	}
	return rc;
}

static void atexit_cleanup(void) {
	int rc = cleanup_module();
	if (rc != 0 && g_ops.install_handlers) {
		fflush(NULL);
		_exit(1);
	}
}

static void on_signal(int sig) {
	if (!g_ops.app_main && !g_stop_requested) {
		g_stop_requested = 1;
		return;
	}

	if (g_loaded && !g_keep_ko && __sync_lock_test_and_set(&g_cleaned_up, 1) == 0) {
		if (g_ops.app_exit)
			g_ops.app_exit();
#if defined(__linux__)
		(void)syscall(__NR_delete_module, __kx_embedded_mod_name, O_NONBLOCK);
#endif
		g_loaded = 0;
	}
	_exit(128 + sig);
}

int kx_run_with_ops(int argc, char **argv, const struct kx_run_ops *ops) {
	if (!ops || !ops->load_gz || !ops->unload_ko || !ops->print_status)
		return 1;

	g_loaded = 0;
	g_keep_ko = 0;
	g_cleaned_up = 0;
	g_stop_requested = 0;
	g_unload_rc = 0;
	memset(&g_load_opts, 0, sizeof(g_load_opts));
	g_ops = *ops;

	int pure_module = (g_ops.app_main == NULL);

	char **app_argv = (char **)calloc((size_t)argc + 1U, sizeof(char *));
	if (!app_argv)
		return 1;

	struct kx_cli_args cli;
	memset(&cli, 0, sizeof(cli));
	cli.app_argv = app_argv;

	const char *bad_arg = NULL;
	if (kx_cli_parse(argc, argv, pure_module, &cli, &bad_arg) != 0) {
		fprintf(stderr,
			"[cortex] invalid option or missing value: '%s' (try '%s %shelp')\n",
			bad_arg ? bad_arg : "", argv[0], pure_module ? "--" : "--kx-");
		free(app_argv);
		return 2;
	}

	g_load_opts = cli.load_opts;
	g_keep_ko = cli.keep_ko;

	if (cli.do_help) {
		kx_cli_print_help(argv[0], __kx_embedded_mod_name, pure_module);
		free(app_argv);
		return 0;
	}

	if (cli.do_status) {
		int rc = g_ops.print_status(0);
		free(app_argv);
		return (rc == 0) ? 0 : 1;
	}

	if (cli.do_unload) {
		int rc = g_ops.unload_ko(__kx_embedded_mod_name, &g_load_opts);
		if (rc != 0)
			fprintf(stderr, "[cortex] unload '%s' failed: %d (%s)\n",
				__kx_embedded_mod_name, rc, strerror(-rc));
		free(app_argv);
		return (rc == 0) ? 0 : 1;
	}

	int rc = g_ops.load_gz(__kx_embedded_ko_gz, __kx_embedded_ko_gz_len, &g_load_opts);
	if (rc == -EEXIST) {
		if (pure_module) {
			printf("[cortex] '%s' is already loaded (run '%s --unload' to remove)\n",
				__kx_embedded_mod_name, argv[0]);
			free(app_argv);
			return 0;
		}
		g_keep_ko = 1;
	} else if (rc != 0) {
		fprintf(stderr, "[cortex] load '%s' failed: %d (%s)\n", __kx_embedded_mod_name, rc,
			strerror(-rc));
		free(app_argv);
		return 1;
	} else {
		g_loaded = 1;
	}

	if (g_ops.install_handlers) {
		atexit(atexit_cleanup);
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_signal;
		sigemptyset(&sa.sa_mask);
		sigaction(SIGINT, &sa, NULL);
		sigaction(SIGTERM, &sa, NULL);
	}

	int app_rc = 0;
	if (g_ops.app_main) {
		app_rc = g_ops.app_main(cli.app_argc, cli.app_argv);
	} else if (g_keep_ko) {
		printf("[cortex] loaded '%s' (resident; run '%s --unload' to remove)\n",
			__kx_embedded_mod_name, argv[0]);
	} else {
		printf("[cortex] loaded '%s' (press Ctrl+C to unload)\n", __kx_embedded_mod_name);
		fflush(stdout);
		while (!g_stop_requested)
			pause();
	}

	int unload_rc = cleanup_module();
	free(app_argv);
	if (app_rc != 0)
		return app_rc;
	return (unload_rc == 0) ? 0 : 1;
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
