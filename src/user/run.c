#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#ifndef __NR_delete_module
#define __NR_delete_module 106
#endif
#endif

extern const char    __kx_embedded_mod_name[];
extern const uint8_t __kx_embedded_ko_gz[];
extern const size_t  __kx_embedded_ko_gz_len;

KX_WEAK const kx_app_main_fn_t __kx_app_main = NULL;
KX_WEAK const kx_app_exit_fn_t __kx_app_exit = NULL;

static volatile sig_atomic_t g_loaded         = 0;
static volatile sig_atomic_t g_keep_ko        = 0;
static volatile sig_atomic_t g_cleaned_up     = 0;
static volatile sig_atomic_t g_stop_requested = 0;
static struct kx_load_opts   g_load_opts;

const char *kx_app_module_name(void)
{
    return __kx_embedded_mod_name;
}

static void cortex_normal_cleanup(void)
{
    if (!g_loaded || g_keep_ko)
        return;
    if (__sync_lock_test_and_set(&g_cleaned_up, 1) != 0)
        return;

    if (__kx_app_exit)
        __kx_app_exit();

    int rc = kx_user_unload_ko(__kx_embedded_mod_name, &g_load_opts);
    if (!__kx_app_main && rc == 0)
        printf("[cortex] unloaded '%s'\n", __kx_embedded_mod_name);
    g_loaded = 0;
}

static void cortex_signal_handler(int sig)
{
    if (!__kx_app_main && !g_stop_requested) {
        g_stop_requested = 1;
        return;
    }

    if (g_loaded && !g_keep_ko && __sync_lock_test_and_set(&g_cleaned_up, 1) == 0) {
        if (__kx_app_exit)
            __kx_app_exit();
#if defined(__linux__)
        (void)syscall(__NR_delete_module, __kx_embedded_mod_name, O_NONBLOCK);
#endif
        g_loaded = 0;
    }
    _exit(128 + sig);
}

static int flag_match(const char *arg, const char *kx_flag,
                      const char *plain_flag, const char *short_flag,
                      int allow_plain)
{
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

static void print_help(const char *prog, int pure_module)
{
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
            prog, __kx_embedded_mod_name,
            p, p, __kx_embedded_mod_name, p, p, p, p, p);
}

int main(int argc, char **argv)
{
    memset(&g_load_opts, 0, sizeof(g_load_opts));
    int pure_module = (__kx_app_main == NULL);
    int do_status = 0;
    int do_unload = 0;
    int do_help   = 0;

    char **app_argv = (char **)calloc((size_t)argc + 1U, sizeof(char *));
    if (!app_argv)
        return 1;
    int app_argc = 0;
    app_argv[app_argc++] = argv[0];

    for (int i = 1; i < argc; i++) {
        if (flag_match(argv[i], "--kx-status", "--status", "-s", pure_module)) {
            do_status = 1;
        } else if (flag_match(argv[i], "--kx-unload", "--unload", "-u", pure_module)) {
            do_unload = 1;
        } else if (flag_match(argv[i], "--kx-keep", "--keep", "-k", pure_module)) {
            g_keep_ko = 1;
        } else if (flag_match(argv[i], "--kx-verbose", "--verbose", "-v", pure_module)) {
            g_load_opts.verbose = 1;
        } else if (flag_match(argv[i], "--kx-force-patch", "--force-patch", NULL, pure_module)) {
            g_load_opts.force_patch = 1;
        } else if (flag_match(argv[i], "--kx-donor", "--donor", NULL, pure_module) && i + 1 < argc) {
            g_load_opts.donor_ko_path = argv[++i];
        } else if (flag_match(argv[i], "--kx-help", "--help", "-h", pure_module)) {
            do_help = 1;
        } else {
            app_argv[app_argc++] = argv[i];
        }
    }
    app_argv[app_argc] = NULL;

    if (do_help) {
        print_help(argv[0], pure_module);
        free(app_argv);
        return 0;
    }

    if (do_status) {
        int rc = kx_user_print_status(0);
        free(app_argv);
        return (rc == 0) ? 0 : 1;
    }

    if (do_unload) {
        int rc = kx_user_unload_ko(__kx_embedded_mod_name, &g_load_opts);
        if (rc != 0)
            fprintf(stderr, "[cortex] unload '%s' failed: %d (%s)\n",
                    __kx_embedded_mod_name, rc, strerror(-rc));
        free(app_argv);
        return (rc == 0) ? 0 : 1;
    }

    int rc = kx_user_load_ko_gz(__kx_embedded_ko_gz, __kx_embedded_ko_gz_len, &g_load_opts);
    if (rc == -EEXIST) {
        if (pure_module) {
            printf("[cortex] '%s' is already loaded (run '%s --unload' to remove)\n",
                   __kx_embedded_mod_name, argv[0]);
            free(app_argv);
            return 0;
        }
        g_keep_ko = 1;
    } else if (rc != 0) {
        fprintf(stderr, "[cortex] load '%s' failed: %d (%s)\n",
                __kx_embedded_mod_name, rc, strerror(-rc));
        free(app_argv);
        return 1;
    } else {
        g_loaded = 1;
    }

    atexit(cortex_normal_cleanup);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = cortex_signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int app_rc = 0;
    if (__kx_app_main) {
        app_rc = __kx_app_main(app_argc, app_argv);
    } else if (g_keep_ko) {
        printf("[cortex] loaded '%s' (resident; run '%s --unload' to remove)\n",
               __kx_embedded_mod_name, argv[0]);
    } else {
        printf("[cortex] loaded '%s' (press Ctrl+C to unload)\n",
               __kx_embedded_mod_name);
        fflush(stdout);
        while (!g_stop_requested)
            pause();
    }

    cortex_normal_cleanup();
    free(app_argv);
    return app_rc;
}
