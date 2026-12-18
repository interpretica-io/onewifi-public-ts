/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief STA: a backhaul AP that claims to be an AP MLD
 *
 * Before a connect, nl80211_connect_sta() of rdk-wifi-hal looks for a
 * Multi-Link element in the IEs of the backhaul BSS (needs_mlo_probe()).
 * When it finds one, it sends a directed probe, takes the MLD address
 * and the link of the AP from the element and the partner links from the
 * Reduced Neighbor Report of the answer (extract_mlo_link_info()), scans
 * each partner link on its frequency, and sets the BSS of wpa_supplicant
 * up for a Multi-Link connect. Each value comes from the frames of an AP
 * the node has not authenticated.
 *
 * The station container of the attacker runs hostapd with the SSID of
 * the backhaul and a passphrase the node does not have, with the
 * elements of @p mlo (onewifi_ts_mlo_case) as vendor elements from its
 * start, so the IEs of the BSS do not change between connects (that is
 * sta/backhaul_ies). The node may still scan the AP in the moment before
 * the elements are set and connect with its IEs without them; on the
 * upstream HAL the next connect then brings the report of H-1, so the
 * test runs on the fixed HAL (decision D-21). The test
 * checks that the HAL saw the element (the trace), that OneWifi has no
 * memory error and still runs, and that the node still connects after
 * it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sta/backhaul_mlo"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define AP_UP_MS        30000
#define CONNECT_MS      90000
/* connects to wait for after the change, as sta/backhaul_ies */
#define CONNECTS_AFTER  3

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *mlo;
    int                   mlo_case;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       mle = { 0 };
    const onewifi_ts_san *bad = NULL;
    te_string             hex = TE_STRING_INIT;
    unsigned int          connects = 0;
    unsigned int          mles = 0;
    unsigned int          i;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(mlo);
    mlo_case = onewifi_ts_mlo_case_parse(mlo);
    if (mlo_case < 0)
        TEST_FAIL("unknown mlo '%s'", mlo);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s as an EasyMesh node", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_MESH_STA);
    TEST_STEP("Start an AP with the backhaul SSID and the elements of "
              "%s, and wait for connects of the node", mlo);
    CHECK_RC(onewifi_ts_ap_start(&ctx, ONEWIFI_TS_AP_ROGUE, AP_UP_MS));
    /* the BSSID is known once the AP has its radio */
    onewifi_ts_mlo_elems(mlo_case, ctx.att_mac, &hex);
    RING("elements: %s", te_string_value(&hex));
    CHECK_RC(onewifi_ts_ap_set_elems(&ctx, te_string_value(&hex), NULL));
    while (connects < CONNECTS_AFTER &&
           onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT,
                                CONNECT_MS))
    {
        connects++;
        onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_MLE, 100, &mle);
        mles += mle.n;
    }

    TEST_STEP("Read how OneWifi took the connects");
    te_motivated_msleep(3000, "let a late report or the end of OneWifi show");
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_MLE, 100, &mle);
    mles += mle.n;
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: elements %s; after the change %u connects of the "
                  "HAL, %u Multi-Link elements found", te_string_value(&hex),
                  connects, mles);

    for (i = 0; i < out.n_san && bad == NULL; i++)
    {
        if (!onewifi_ts_san_at_start(&out.san[i]) &&
            strcmp(out.san[i].top, "json_parse_string") != 0)
            bad = &out.san[i];
    }
    if (bad != NULL)
        TEST_VERDICT("AddressSanitizer %s in %s from %s when the backhaul AP "
                     "claims to be an AP MLD (%s)", bad->kind, bad->top,
                     bad->top_from, mlo);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d when the backhaul AP "
                     "claims to be an AP MLD (%s)", out.exit_code, mlo);
    if (mles == 0)
        TEST_VERDICT("trace.target-not-reached: the HAL did not find the "
                     "Multi-Link element (%s)", mlo);
    if (connects < CONNECTS_AFTER)
        TEST_VERDICT("The node stopped connecting when the backhaul AP "
                     "claims to be an AP MLD (%s)", mlo);
    TEST_SUCCESS;

cleanup:
    te_string_free(&hex);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
