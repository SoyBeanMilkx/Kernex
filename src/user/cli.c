#include "user.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int flag_match(const char *arg, const char *kx_flag, const char *plain_flag,
	const char *short_flag, int allow_plain) {
	if (strcmp(arg, kx_flag) == 0)
		return 1;
	if (allow_plain) {
		if (plain_flag && strcmp(arg, plain_flag) == 0)
			return 1;
		if (short_flag && strcmp(arg, short_flag) == 0)
			return 1;
	}
	return 0;
}

void kx_cli_print_help(const char *prog, const char *mod_name, int pure_module) {
	const char *p = pure_module ? "--" : "--kx-";
	fprintf(stderr,
		"Usage: %s [options] (embedded module: %s)\n"
		"  %skeep          Load module and keep it resident after exit\n"
		"  %sunload        Unload '%s' from kernel and exit\n"
		"  %sstatus        Show live kx_hub status and exit\n"
		"  %sdonor <ko>    Use explicit donor .ko for ELF cloning\n"
		"  %sforce-patch   Force donor cloning even if vermagic matches\n"
		"  %sverbose       Print verbose loader diagnostics\n"
		"  %shelp          Show this help and exit\n",
		prog, mod_name, p, p, mod_name, p, p, p, p, p);
}

int kx_cli_parse(
	int argc, char **argv, int pure_module, struct kx_cli_args *out, const char **out_bad_arg) {
	if (!out || !out->app_argv || argc < 1 || !argv)
		return -EINVAL;

	memset(&out->load_opts, 0, sizeof(out->load_opts));
	out->do_status = 0;
	out->do_unload = 0;
	out->do_help = 0;
	out->keep_ko = 0;
	out->app_argc = 0;
	out->app_argv[out->app_argc++] = argv[0];
	if (out_bad_arg)
		*out_bad_arg = NULL;

	for (int i = 1; i < argc; i++) {
		if (!pure_module && strcmp(argv[i], "--") == 0) {
			for (int j = i + 1; j < argc; j++)
				out->app_argv[out->app_argc++] = argv[j];
			break;
		}
		if (flag_match(argv[i], "--kx-status", "--status", "-s", pure_module)) {
			out->do_status = 1;
		} else if (flag_match(argv[i], "--kx-unload", "--unload", "-u", pure_module)) {
			out->do_unload = 1;
		} else if (flag_match(argv[i], "--kx-keep", "--keep", "-k", pure_module)) {
			out->keep_ko = 1;
		} else if (flag_match(argv[i], "--kx-verbose", "--verbose", "-v", pure_module)) {
			out->load_opts.verbose = 1;
		} else if (flag_match(argv[i], "--kx-force-patch", "--force-patch", NULL,
				   pure_module)) {
			out->load_opts.force_patch = 1;
		} else if (flag_match(argv[i], "--kx-donor", "--donor", NULL, pure_module)) {
			if (i + 1 >= argc || !argv[i + 1] || !argv[i + 1][0]) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			out->load_opts.donor_ko_path = argv[++i];
		} else if (flag_match(argv[i], "--kx-help", "--help", "-h", pure_module)) {
			out->do_help = 1;
		} else if (pure_module || strncmp(argv[i], "--kx-", 5) == 0) {
			if (out_bad_arg)
				*out_bad_arg = argv[i];
			return -EINVAL;
		} else {
			out->app_argv[out->app_argc++] = argv[i];
		}
	}
	out->app_argv[out->app_argc] = NULL;
	return 0;
}
