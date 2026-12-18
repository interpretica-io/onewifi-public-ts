/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the build set of the run on the IUT agent
 *
 * harness/build-lab.sh builds OneWifi for the Banana Pi R4 target of the
 * RDK-B recipes (rdk-wifi-hal and the hostap 2.11 of rdk-wifi-libhostap),
 * upstream and fixed, plain and with AddressSanitizer (decision D-11). It
 * stages the /nvram OneWifi reads at first start, the configuration client
 * of the suite and the station. The test checks every entry with tapi_fs on
 * the IUT agent: present, a regular file, executable where it must be, not
 * writable by group or others, and not readable by them when it holds the
 * passphrase. A known-bad control entry that the build set must not have is
 * checked the same way and must be reported missing, or the check itself is
 * broken.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/install_manifest"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "tapi_fs.h"
#include "onewifi_ts.h"

typedef struct manifest_entry {
    const char *rel;
    bool        exec;
    bool        secret;     /* holds the passphrase: 0600 */
} manifest_entry;

static const manifest_entry manifest[] = {
    { "bin/OneWifi.vuln", true, false },
    { "bin/OneWifi.vuln.asan", true, false },
    { "bin/OneWifi.fixed", true, false },
    { "bin/OneWifi.fixed.asan", true, false },
    { "bin/OneWifi.vuln.tsan", true, false },
    { "bin/OneWifi.fixed.tsan", true, false },
    { "bin/ow_vap_security", true, false },
    { "bin/wpa_supplicant", true, false },
    { "rootfs/nvram/EasymeshCfg.json", false, false },
    { "rootfs/nvram/rdkb_user_easymesh_off", false, false },
    { "rootfs/nvram/wifiCtrlDbg", false, false },
    { "rootfs/nvram/wifiMonDbg", false, false },
    { "rootfs/nvram/wifi_defaults.txt", false, true },
    { "sta/sta.conf", false, true },
    { "sta/ap.conf", false, true },
    { "sta/ap-backhaul.conf", false, true },
};

/* Known-bad control: never staged. */
static const char *control = "bin/onewifi-ts-control-not-staged";

static void
check_entry(onewifi_ts_ctx *ctx, const char *rel, bool exec, bool secret,
            tapi_kernel_issues *issues)
{
    tapi_fs_entry e;
    char          path[512];
    te_errno      rc;

    memset(&e, 0, sizeof(e));
    onewifi_ts_path(ctx, rel, path, sizeof(path));
    rc = tapi_fs_stat(ctx->iut_factory, path, &e);
    if (TE_RC_GET_ERROR(rc) == TE_ENOENT)
    {
        tapi_kernel_issues_add(issues, "deploy.missing", rel,
                               "%s is not staged", path);
        return;
    }
    if (rc != 0)
        TEST_FAIL("cannot stat %s on the IUT agent: %r", path, rc);
    RING("%s mode %o uid %u size %llu", path, e.mode, e.uid,
         (unsigned long long)e.size);
    if (TAPI_FS_TYPE(e.mode) != TAPI_FS_TYPE_REG)
        tapi_kernel_issues_add(issues, "deploy.type", rel, "mode %o", e.mode);
    if (exec && (e.mode & 0111) == 0)
        tapi_kernel_issues_add(issues, "deploy.not-executable", rel,
                               "mode %o", e.mode);
    if ((e.mode & 0022) != 0)
        tapi_kernel_issues_add(issues, "deploy.writable", rel, "mode %o",
                               e.mode);
    if (secret && (e.mode & 0077) != 0)
        tapi_kernel_issues_add(issues, "deploy.secret-readable", rel,
                               "mode %o", e.mode);
    tapi_fs_entry_free(&e);
}

int
main(int argc, char **argv)
{
    onewifi_ts_ctx     ctx;
    tapi_kernel_issues issues;
    tapi_kernel_issues ctl;
    te_string          verdict = TE_STRING_INIT;
    size_t             i;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    tapi_kernel_issues_init(&issues);
    tapi_kernel_issues_init(&ctl);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, "vuln", "plain"));

    TEST_STEP("Known-bad control: an entry that is not staged");
    check_entry(&ctx, control, true, false, &ctl);
    if (tapi_kernel_issues_count(&ctl) != 1)
        TEST_FAIL("the control entry %s was not reported missing: the "
                  "check is broken", control);

    TEST_STEP("Check the build set under %s", ctx.root);
    for (i = 0; i < TE_ARRAY_LEN(manifest); i++)
        check_entry(&ctx, manifest[i].rel, manifest[i].exec,
                    manifest[i].secret, &issues);

    tapi_kernel_issues_log(&issues);
    if (tapi_kernel_issues_verdict(&issues, &verdict))
        TEST_VERDICT("%s", verdict.ptr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&verdict);
    tapi_kernel_issues_free(&ctl);
    tapi_kernel_issues_free(&issues);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
