/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief STA: a backhaul AP whose elements grow between two connects
 *
 * The backhaul station of an EasyMesh node connects through
 * nl80211_connect_sta() of rdk-wifi-hal. Upstream allocates
 * wpa_s.current_bss with room for the IEs of the BSS only on the first
 * connect, and each later connect clears it with memset() by the length
 * of its own IEs. The IEs come from the scan result of the BSS, and any
 * AP in radio range with the SSID of the backhaul is picked, before any
 * authentication (findings-intake H-1).
 *
 * The station container of the attacker runs hostapd with the SSID of
 * the backhaul and a passphrase the node does not have, first with one
 * set of vendor elements, then with another: @p ies "grow" goes from none to @p bytes,
 * "same" keeps @p bytes, "shrink" goes from @p bytes to none. The test checks that the HAL
 * reached the connect with the second elements (the trace), and that
 * OneWifi still runs with no memory error.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sta/backhaul_ies"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define AP_UP_MS        30000
#define CONNECT_MS      90000
/*
 * Connects to wait for after the change: the first one may still use the
 * scan of the old elements, and the node scans again before each retry.
 */
#define CONNECTS_AFTER  3

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *ies;
    unsigned int          bytes;
    unsigned int          first;
    unsigned int          second;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       conn;
    onewifi_ts_seen       hal;
    onewifi_ts_seen       scan;
    const onewifi_ts_san *bad = NULL;
    unsigned int          i;
    unsigned int          connects = 0;
    unsigned int          scans = 0;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(ies);
    TEST_GET_UINT_PARAM(bytes);
    if (strcmp(ies, "grow") == 0)
        first = 0, second = bytes;
    else if (strcmp(ies, "same") == 0)
        first = bytes, second = bytes;
    else if (strcmp(ies, "shrink") == 0)
        first = bytes, second = 0;
    else
        TEST_FAIL("unknown ies '%s'", ies);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s as an EasyMesh node", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_MESH_STA);
    TEST_STEP("Start an AP with the backhaul SSID and %u bytes of vendor "
              "elements, and wait for a connect of the node", first);
    CHECK_RC(onewifi_ts_ap_start(&ctx, ONEWIFI_TS_AP_ROGUE, AP_UP_MS));
    CHECK_RC(onewifi_ts_ap_elems(&ctx, first));
    if (!onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT, CONNECT_MS))
        TEST_VERDICT("trace.target-not-reached: the node did not connect to "
                     "the AP with %u bytes of vendor elements", first);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_CONNECT, 500, &conn);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT, 500, &hal);
    RING("first AP: %u connects of OneWifi (%s), %u of the HAL", conn.n,
         conn.first, hal.n + 1);

    TEST_STEP("Give the AP %u bytes of vendor elements, and wait for a "
              "connect of the node", second);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_SCAN, 100, &scan);
    CHECK_RC(onewifi_ts_ap_elems(&ctx, second));
    while (connects < CONNECTS_AFTER &&
           onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT,
                                CONNECT_MS))
    {
        connects++;
        onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_SCAN, 100, &scan);
        /* a connect after a scan of the new elements */
        if (scan.n > 0)
            scans++;
    }

    TEST_STEP("Read how OneWifi took the connect");
    te_motivated_msleep(3000, "let a late report or the end of OneWifi show");
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_CONNECT, 500, &conn);
    TEST_ARTIFACT("trace: vendor elements %u then %u bytes; after the "
                  "change %u connects of the HAL, %u of them after a new "
                  "scan; connects of OneWifi %u (%s)", first, second,
                  connects, scans, conn.n, conn.all);

    /* the report in the connect first, then any other new report except
     * the one of the start of a node (sta/node_start) */
    for (i = 0; i < out.n_san; i++)
    {
        if (strcmp(out.san[i].top, "nl80211_connect_sta") == 0)
            TEST_VERDICT("AddressSanitizer %s in nl80211_connect_sta when the "
                         "elements of the backhaul AP go from %u to %u bytes",
                         out.san[i].kind, first, second);
    }
    for (i = 0; i < out.n_san && bad == NULL; i++)
    {
        if (!onewifi_ts_san_at_start(&out.san[i]) &&
            strcmp(out.san[i].top, "json_parse_string") != 0)
            bad = &out.san[i];
    }
    if (bad != NULL)
        TEST_VERDICT("AddressSanitizer %s in %s when the elements of the "
                     "backhaul AP go from %u to %u bytes", bad->kind,
                     bad->top, first, second);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d when the elements of the "
                     "backhaul AP go from %u to %u bytes", out.exit_code,
                     first, second);
    if (scans == 0)
        TEST_VERDICT("trace.target-not-reached: the node did not connect to "
                     "the AP with %u bytes of vendor elements", second);
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
