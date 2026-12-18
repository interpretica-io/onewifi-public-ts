/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief STA: the node joins the backhaul, and joins it again
 *
 * An EasyMesh node reads the SSID and passphrase of the backhaul from
 * EasymeshCfg.json, and its backhaul station connects to the BSS of the
 * controller with them. The other tests of the group show what an AP of
 * an attacker does to the node; this one shows how far the node gets
 * with the AP of the backhaul, so that a clean result there means
 * something.
 *
 * The station container runs hostapd as the controller runs the
 * backhaul BSS (sta/ap-backhaul.conf: WPA3-Personal with management frame
 * protection, the passphrase of EasymeshCfg.json, Multi-AP backhaul), or
 * as the AP of an attacker with another passphrase and WPA2 (sta/ap.conf).
 * @p flow selects what the test does:
 * - "join": the AP of the backhaul; the node must authenticate with SAE,
 *   which needs the passphrase on both sides, associate and reach the
 *   connected state;
 * - "rogue": the AP of the attacker; the node must try it (the connect
 *   of the HAL), must not reach the connected state, and must go on
 *   scanning;
 * - "rogue_restart": as "rogue", and the AP restarts its BSS while the
 *   node tries it; the node must try it again.
 *
 * The trace is the station the AP keeps for the node (its flags), the
 * connection state of the mesh station that OneWifi logs
 * (ext_set_conn_state()), the connect of the HAL, and the errors of the
 * HAL on the way: a refused registration for management frames, a
 * refused authentication request, a failed EAPOL send.
 *
 * On the mac80211 radios of the lab the node does not get to the
 * connected state (decision D-20). The test reports where it stops with
 * its own verdict.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sta/backhaul_connect"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "te_str.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define AP_UP_MS        30000
#define JOIN_MS         90000
/* "rogue": how long the node has to fail; it retries every 7 s */
#define ROGUE_MS        45000
#define POLL_MS         1000

/*
 * Wait for the AP to have the node authenticated and associated, and
 * collect the connection states of the node meanwhile.
 */
static bool
wait_assoc(onewifi_ts_ctx *ctx, int timeout_ms, te_string *states,
           bool *connected, char *flags, size_t size)
{
    onewifi_ts_seen seen;
    int             waited;

    for (waited = 0; waited < timeout_ms; waited += POLL_MS)
    {
        onewifi_ts_seen_read(&ctx->ow, ONEWIFI_TS_L_EXT_STATE, POLL_MS,
                             &seen);
        if (seen.n > 0)
        {
            te_string_append(states, "%s", seen.all);
            if (strncmp(seen.all, "connected;", 10) == 0 ||
                strstr(seen.all, ";connected;") != NULL)
                *connected = true;
        }
        if (onewifi_ts_ap_sta_flags(ctx, flags, size) != 0)
            te_strlcpy(flags, "", size);
        if (strstr(flags, "[AUTH]") != NULL &&
            strstr(flags, "[ASSOC]") != NULL)
            return true;
    }
    return false;
}

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *flow;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       hal;
    onewifi_ts_seen       scan;
    onewifi_ts_seen       mgmt;
    onewifi_ts_seen       auth;
    onewifi_ts_seen       eapol;
    onewifi_ts_seen       ap;
    const onewifi_ts_san *bad = NULL;
    te_string             states = TE_STRING_INIT;
    char                  flags[128] = "";
    bool                  rogue;
    bool                  rejoin;
    bool                  assoc;
    bool                  tried = false;
    bool                  retried = false;
    bool                  connected = false;
    unsigned int          i;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(flow);
    rejoin = strcmp(flow, "rogue_restart") == 0;
    rogue = rejoin || strcmp(flow, "rogue") == 0;
    if (!rogue && strcmp(flow, "join") != 0)
        TEST_FAIL("unknown flow '%s'", flow);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s as an EasyMesh node", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_MESH_STA);
    TEST_STEP("Start the AP %s and wait for the node to join it",
              rogue ? ONEWIFI_TS_AP_ROGUE : ONEWIFI_TS_AP_BACKHAUL);
    CHECK_RC(onewifi_ts_ap_start(&ctx, rogue ? ONEWIFI_TS_AP_ROGUE :
                                 ONEWIFI_TS_AP_BACKHAUL, AP_UP_MS));
    if (rejoin)
    {
        onewifi_ts_seen drop;

        tried = onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT,
                                     JOIN_MS);
        if (tried)
        {
            TEST_STEP("Restart the BSS of the AP while the node tries it, "
                      "and wait for the node to try it again");
            te_string_append(&states, "[restart] ");
            CHECK_RC(onewifi_ts_ap_restart(&ctx));
            onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT, 100,
                                 &drop);
            retried = onewifi_ts_wait_line(&ctx.ow,
                                           ONEWIFI_TS_L_HAL_CONNECT,
                                           JOIN_MS);
        }
    }
    assoc = wait_assoc(&ctx, rogue ? ROGUE_MS : JOIN_MS, &states,
                       &connected, flags, sizeof(flags));
    /* the rest of the handshake, and a late connected state */
    if (assoc)
    {
        char rest[128];

        wait_assoc(&ctx, 15000, &states, &connected, rest, sizeof(rest));
    }
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_CONNECT, 500, &hal);

    TEST_STEP("Read how OneWifi took it");
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_SCAN, 8000, &scan);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_NO_MGMT, 100, &mgmt);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_AUTH_ERR, 100, &auth);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_EAPOL_ERR, 100, &eapol);
    onewifi_ts_seen_read(&ctx.wpas, ONEWIFI_TS_L_AP_EVENT, 100, &ap);
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: station of the AP %s%s; connection states %s; "
                  "connects of the HAL %u; scans at the end %u; refused "
                  "registrations for management frames %u; refused "
                  "authentications %u (%s); failed EAPOL sends %u (%s); "
                  "events of the AP %s", flags[0] != '\0' ? flags : "none",
                  rejoin ? (retried ? "; the node tried the AP again after "
                            "its restart" : "; the node did not try the AP "
                            "again after its restart") : "",
                  states.len > 0 ? te_string_value(&states) : "none",
                  hal.n, scan.n, mgmt.n, auth.n, auth.n > 0 ? auth.first : "",
                  eapol.n, eapol.n > 0 ? eapol.first : "",
                  ap.n > 0 ? ap.all : "none");

    for (i = 0; i < out.n_san && bad == NULL; i++)
    {
        if (!onewifi_ts_san_at_start(&out.san[i]) &&
            strcmp(out.san[i].top, "json_parse_string") != 0)
            bad = &out.san[i];
    }
    if (bad != NULL)
        TEST_VERDICT("AddressSanitizer %s in %s from %s when the node joins "
                     "the backhaul (%s)", bad->kind, bad->top, bad->top_from,
                     flow);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d when the node joins the "
                     "backhaul (%s)", out.exit_code, flow);
    if (rogue)
    {
        if (connected)
            TEST_VERDICT("The node reached the connected state with an AP "
                         "that does not have the backhaul passphrase");
        if (hal.n == 0 && !tried)
            TEST_VERDICT("trace.target-not-reached: the node did not try "
                         "the AP");
        if (rejoin && !retried)
            TEST_VERDICT("The node did not try the AP again after the AP "
                         "restarted its BSS");
        if (scan.n == 0)
            TEST_VERDICT("The node stopped scanning after it failed to join "
                         "an AP");
        TEST_SUCCESS;
    }
    if (!assoc && auth.n > 0)
        TEST_VERDICT("The kernel refused the SAE authentication of the HAL "
                     "with the AP of the backhaul (error %s)", auth.first);
    if (!assoc)
        TEST_VERDICT("The node did not authenticate with SAE and associate "
                     "with the AP of the backhaul");
    if (!connected && mgmt.n > 0)
        TEST_VERDICT("The node did not reach the connected state: the HAL "
                     "did not set the station up when the kernel refused "
                     "its registration for management frames");
    if (!connected)
        TEST_VERDICT("The node did not reach the connected state with the "
                     "AP of the backhaul");
    TEST_SUCCESS;

cleanup:
    te_string_free(&states);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
