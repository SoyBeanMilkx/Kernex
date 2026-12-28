#include "user.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static const struct kx_cli_opt_spec g_cli_opts[] = {
	{KX_OPT_KEEP, "keep", "-k", NULL, "Load module and keep it resident after exit"},
	{KX_OPT_UNLOAD, "unload", "-u", NULL, "Unload embedded module from kernel and exit"},
	{KX_OPT_STATUS, "status", "-s", NULL, "Show live kx_hub status and exit"},
	{KX_OPT_DONOR, "donor", NULL, "<ko>", "Use explicit donor .ko for ELF cloning"},
	{KX_OPT_FORCE_PATCH, "force-patch", NULL, NULL,
		"Force donor cloning even if vermagic matches"},
	{KX_OPT_VERBOSE, "verbose", "-v", NULL, "Print verbose loader diagnostics"},
	{KX_OPT_HELP, "help", "-h", NULL, "Show this help and exit"},
};

static const struct kx_cli_opt_spec *find_opt(const char *arg, int pure_module) {
	for (size_t i = 0; i < KX_ARRAY_SIZE(g_cli_opts); i++) {
		const struct kx_cli_opt_spec *opt = &g_cli_opts[i];
		if (strncmp(arg, "--kx-", 5) == 0 && strcmp(arg + 5, opt->name) == 0)
			return opt;
		if (!pure_module)
			continue;
		if (strncmp(arg, "--", 2) == 0 && strcmp(arg + 2, opt->name) == 0)
			return opt;
		if (opt->short_opt && strcmp(arg, opt->short_opt) == 0)
			return opt;
	}
	return NULL;
}

static int set_action(struct kx_cli_args *out, enum kx_cli_action act) {
	if (out->action != KX_ACTION_RUN && out->action != act)
		return -EINVAL;
	out->action = act;
	return 0;
}

void kx_cli_print_help(const char *prog, const char *mod_name, int pure_module) {
	const char *p = pure_module ? "--" : "--kx-";
	fprintf(stderr, "Usage: %s [options] (embedded module: %s)\n", prog, mod_name);
	for (size_t i = 0; i < KX_ARRAY_SIZE(g_cli_opts); i++) {
		const struct kx_cli_opt_spec *opt = &g_cli_opts[i];
		char label[40];
		if (opt->arg_name)
			snprintf(label, sizeof(label), "%s%s %s", p, opt->name, opt->arg_name);
		else
			snprintf(label, sizeof(label), "%s%s", p, opt->name);
		fprintf(stderr, "  %-20s %s\n", label, opt->desc);
	}
}

int kx_cli_parse(
	int argc, char **argv, int pure_module, struct kx_cli_args *out, const char **out_bad_arg) {
	if (!out || !out->app_argv || argc < 1 || !argv)
		return -EINVAL;

	char **app_argv = out->app_argv;
	memset(out, 0, sizeof(*out));
	out->app_argv = app_argv;
	out->action = KX_ACTION_RUN;
	out->app_argv[out->app_argc++] = argv[0];
	if (out_bad_arg)
		*out_bad_arg = NULL;

	for (int i = 1; i < argc; i++) {
		if (!pure_module && strcmp(argv[i], "--") == 0) {
			for (int j = i + 1; j < argc; j++)
				out->app_argv[out->app_argc++] = argv[j];
			break;
		}
		const struct kx_cli_opt_spec *opt = find_opt(argv[i], pure_module);
		if (!opt) {
			if (pure_module || strncmp(argv[i], "--kx-", 5) == 0) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			out->app_argv[out->app_argc++] = argv[i];
			continue;
		}

		switch (opt->id) {
		case KX_OPT_KEEP:
			out->keep_ko = 1;
			break;
		case KX_OPT_UNLOAD:
			if (set_action(out, KX_ACTION_UNLOAD) != 0) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			break;
		case KX_OPT_STATUS:
			if (set_action(out, KX_ACTION_STATUS) != 0) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			break;
		case KX_OPT_HELP:
			if (set_action(out, KX_ACTION_HELP) != 0) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			break;
		case KX_OPT_DONOR:
			if (i + 1 >= argc || !argv[i + 1] || !argv[i + 1][0]) {
				if (out_bad_arg)
					*out_bad_arg = argv[i];
				return -EINVAL;
			}
			out->load_opts.donor_ko_path = argv[++i];
			break;
		case KX_OPT_FORCE_PATCH:
			out->load_opts.force_patch = 1;
			break;
		case KX_OPT_VERBOSE:
			out->load_opts.verbose = 1;
			break;
		}
	}
	out->app_argv[out->app_argc] = NULL;
	return 0;
}
