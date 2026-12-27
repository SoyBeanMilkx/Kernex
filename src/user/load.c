#include "internal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/utsname.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#ifndef __NR_init_module
#define __NR_init_module   105
#endif
#ifndef __NR_delete_module
#define __NR_delete_module 106
#endif
#endif

static int acquire_kernex_lock(const char *override_path)
{
    const char *paths[3] = {
        override_path,
        "/data/local/tmp/.kernex.lock",
        "/tmp/.kernex.lock",
    };

    for (int i = 0; i < 3; i++) {
        if (!paths[i] || !paths[i][0])
            continue;
        int fd = open(paths[i], O_CREAT | O_RDWR, 0600);
        if (fd >= 0) {
            if (flock(fd, LOCK_EX) == 0)
                return fd;
            close(fd);
        }
    }
    return -1;
}

static void release_kernex_lock(int fd)
{
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

int kx_user_load_ko_mem(const uint8_t *ko_buf, size_t ko_len,
                        const struct kx_load_opts *opts)
{
    if (!ko_buf || ko_len == 0)
        return -EINVAL;

    struct kx_load_opts def_opts;
    memset(&def_opts, 0, sizeof(def_opts));
    if (!opts)
        opts = &def_opts;

    int lock_fd = acquire_kernex_lock(opts->lock_path);

    struct kx_boot_blob boot;
    int rc = kx_kallsyms_fill_boot("/proc/kallsyms", &boot);
    if (rc != 0) {
        if (opts->verbose)
            fprintf(stderr, "[cortex] failed to read /proc/kallsyms: %d (need root?)\n", rc);
        release_kernex_lock(lock_fd);
        return rc;
    }

    struct kx_discover_reply disc;
    if (kx_user_discover(&disc) == 0) {
        boot.discovered_api_addr = disc.api_addr;
        boot.discovered_token    = disc.session_token;
        boot.flags              |= KX_BOOT_F_HUB_HINT;
        if (opts->verbose) {
            fprintf(stderr, "[cortex] discovered live kx_hub v%u.%u at 0x%llx (ref=%d, clients=%u)\n",
                    disc.abi_major, disc.abi_minor,
                    (unsigned long long)disc.hub_base,
                    disc.refcount, disc.client_count);
        }
    } else if (opts->verbose) {
        fprintf(stderr, "[cortex] no live kx_hub found; embedded .ko will bootstrap a new hub\n");
    }

    struct kx_donor_info donor;
    int have_donor = (kx_donor_find(opts->donor_ko_path, &donor) == 0);
    if (have_donor && opts->verbose) {
        fprintf(stderr, "[cortex] donor=%s vermagic='%s' crc=0x%08x this_mod=%u cfi_mode=%d\n",
                donor.donor_path, donor.vermagic, donor.module_layout_crc,
                donor.this_module_size, (int)donor.cfi_mode);
    }

    struct utsname uts;
    const char *release = (uname(&uts) == 0) ? uts.release : "";

    uint8_t *final_ko = NULL;
    size_t final_len = 0;
    rc = kx_elf_prepare_ko(ko_buf, ko_len,
                           have_donor ? &donor : NULL,
                           &boot, release, opts->force_patch,
                           &final_ko, &final_len);
    if (rc != 0) {
        if (opts->verbose)
            fprintf(stderr, "[cortex] ELF prepare failed: %d\n", rc);
        release_kernex_lock(lock_fd);
        return rc;
    }

#if defined(__linux__)
    const char *params = opts->module_params ? opts->module_params : "";
    long sys_rc = syscall(__NR_init_module, final_ko, (unsigned long)final_len, params);
    rc = (sys_rc == 0) ? 0 : -errno;
    if (opts->verbose) {
        if (rc == 0)
            fprintf(stderr, "[cortex] init_module succeeded (%zu bytes)\n", final_len);
        else
            fprintf(stderr, "[cortex] init_module failed: %d (%s)\n", rc, strerror(-rc));
    }
#else
    rc = -ENOSYS;
#endif

    free(final_ko);
    release_kernex_lock(lock_fd);
    return rc;
}

int kx_user_load_ko_gz(const uint8_t *gz_buf, size_t gz_len,
                       const struct kx_load_opts *opts)
{
    uint8_t *ko_buf = NULL;
    size_t ko_len = 0;
    int rc = kx_user_decompress_gz(gz_buf, gz_len, &ko_buf, &ko_len);
    if (rc != 0) {
        if (opts && opts->verbose)
            fprintf(stderr, "[cortex] gzip decompress failed: %d\n", rc);
        return rc;
    }

    rc = kx_user_load_ko_mem(ko_buf, ko_len, opts);
    free(ko_buf);
    return rc;
}

int kx_user_unload_ko(const char *module_name, const struct kx_load_opts *opts)
{
    if (!module_name || !module_name[0])
        return -EINVAL;

    int lock_fd = acquire_kernex_lock(opts ? opts->lock_path : NULL);
    int rc = 0;

#if defined(__linux__)
    long sys_rc = syscall(__NR_delete_module, module_name, O_NONBLOCK);
    rc = (sys_rc == 0) ? 0 : -errno;
    if (opts && opts->verbose) {
        if (rc == 0)
            fprintf(stderr, "[cortex] delete_module('%s') succeeded\n", module_name);
        else
            fprintf(stderr, "[cortex] delete_module('%s') failed: %d (%s)\n",
                    module_name, rc, strerror(-rc));
    }
#else
    rc = -ENOSYS;
#endif

    release_kernex_lock(lock_fd);
    return rc;
}
