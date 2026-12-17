/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: a client connects, as in daily use
 *
 * The station of the ATT agent connects to the VAP of the DUT twice: with
 * SAE on the WPA3-Personal VAP, or with no key on the open VAP. Each
 * association must reach device_associated() of the monitor of OneWifi
 * (the trace). On the WPA3 VAP the monitor must parse the RSN element of
 * the station as the station sent it: GCMP-256, SAE-EXT-KEY, capabilities
 * 0xcc. An open association carries no RSN element and must give no RSN
 * line. OneWifi must still run with no new memory error.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/smoke"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define CONNECT_MS  60000
#define ROUNDS      2

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *vap;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       assoc;
    onewifi_ts_seen       cipher;
    onewifi_ts_seen       akm;
    onewifi_ts_seen       caps;
    const onewifi_ts_san *bad;
    char                  state[64];
    bool                  open_vap;
    int                   net;
    int                   round;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(vap);
    open_vap = strcmp(vap, "open") == 0;
    net = open_vap ? ONEWIFI_TS_NET_OPEN : ONEWIFI_TS_NET_SAE;

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, "plain"));
    TEST_STEP("Start OneWifi with the VAP in mode %s", vap);
    ONEWIFI_TS_DUT_START(&ctx, open_vap ? ONEWIFI_TS_VAP_OPEN :
                                          ONEWIFI_TS_VAP_SAE);
    TEST_STEP("Start the station");
    CHECK_RC(onewifi_ts_sta_start(&ctx));

    for (round = 1; round <= ROUNDS; round++)
    {
        TEST_SUBSTEP("Connection %d of %d", round, ROUNDS);
        if (onewifi_ts_sta_connect(&ctx, net, CONNECT_MS, state) != 0)
            TEST_VERDICT("the station did not connect to the %s VAP: "
                         "wpa_state %s", vap, state);
        if (!onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_ASSOC, 10000))
            TEST_VERDICT("trace.target-not-reached: device_associated did "
                         "not run for a station that connected");
        CHECK_RC(onewifi_ts_sta_disconnect(&ctx));
        te_motivated_msleep(1000, "let the DUT see the station leave");
    }

    TEST_STEP("Check what the monitor parsed");
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_ASSOC, 500, &assoc);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_CIPHER, 500, &cipher);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_AKM, 500, &akm);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_CAPS, 500, &caps);
    /* the waits above took one device_associated line per connection */
    TEST_ARTIFACT("trace: %u device_associated lines over one per "
                  "connection; RSN cipher %u (%s), AKM %u "
                  "(%s), capabilities %u (%s)", assoc.n, cipher.n,
                  cipher.last, akm.n, akm.last, caps.n, caps.last);
    if (open_vap)
    {
        if (cipher.n + akm.n + caps.n != 0)
            TEST_VERDICT("the monitor parsed an RSN element of an open "
                         "association");
    }
    else
    {
        if (cipher.n != ROUNDS || akm.n != ROUNDS || caps.n != ROUNDS)
            TEST_VERDICT("the monitor did not parse the RSN element of "
                         "each association");
        if (strcmp(cipher.last, "gcmp-256") != 0 ||
            strcmp(akm.last, "sae-ext") != 0 ||
            strcmp(caps.last, "0xcc") != 0)
            TEST_VERDICT("the monitor parsed the RSN element of the station "
                         "into other values");
    }

    TEST_STEP("Check that OneWifi still runs with no new memory error");
    onewifi_ts_outcome_get(&ctx, 0, &out);
    onewifi_ts_outcome_log(&out);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d", out.exit_code);
    if (onewifi_ts_outcome_new_san(&out, &bad) > 0)
        TEST_VERDICT("AddressSanitizer %s in %s", bad->kind, bad->top);
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
