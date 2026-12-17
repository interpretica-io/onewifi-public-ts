/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Action: GAS Initial Request frames shorter than their fields
 *
 * OneWifi takes every public action frame the radio receives, from any
 * station, before association and with no key: mgmt_wifi_frame_recv() ->
 * get_action_frame_evt_params() -> get_gas_init_frame_evt_params(). The
 * upstream parser reads the Advertisement Protocol element before it checks
 * that the frame holds one, and takes the protocol ID and the DPP OUI type
 * from the tuple without checking the element length, so the bytes after
 * the element pick the handler (findings-intake F-2).
 *
 * The station of the ATT agent sends the frame of a case to the BSSID of
 * the DUT with MGMT_TX, unassociated. The test checks that the parser ran
 * (the trace), that it read no byte past the frame or the element, and
 * that a valid ANQP request still reaches its handler afterwards.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "action/gas_init"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "te_dbuf.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

typedef struct gas_seen {
    onewifi_ts_seen adv;
    onewifi_ts_seen bad;
    onewifi_ts_seen anqp;
    onewifi_ts_seen dpp;
} gas_seen;

static void
gas_read(onewifi_ts_ctx *ctx, gas_seen *g)
{
    te_motivated_msleep(2000, "let OneWifi parse the frame");
    onewifi_ts_seen_read(&ctx->ow, ONEWIFI_TS_L_GAS_ADV, 500, &g->adv);
    onewifi_ts_seen_read(&ctx->ow, ONEWIFI_TS_L_GAS_BAD, 500, &g->bad);
    onewifi_ts_seen_read(&ctx->ow, ONEWIFI_TS_L_GAS_ANQP, 500, &g->anqp);
    onewifi_ts_seen_read(&ctx->ow, ONEWIFI_TS_L_GAS_DPP, 500, &g->dpp);
    TEST_ARTIFACT("trace: advertisement element %u (%s); rejected %u (%s); "
                  "ANQP %u (%s); DPP %u (%s)", g->adv.n, g->adv.all,
                  g->bad.n, g->bad.all, g->anqp.n, g->anqp.all, g->dpp.n,
                  g->dpp.all);
}

static void
send_body(onewifi_ts_ctx *ctx, int act_case)
{
    te_dbuf body = TE_DBUF_INIT(0);

    onewifi_ts_act_body(act_case, &body);
    RING("action frame body of %zu bytes", body.len);
    CHECK_RC(onewifi_ts_sta_action(ctx, body.ptr, body.len));
    te_dbuf_free(&body);
}

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *act_case_name;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    const onewifi_ts_san *bad;
    gas_seen              g;
    gas_seen              after;
    int                   act_case;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(act_case_name);
    act_case = onewifi_ts_act_case_parse(act_case_name);
    if (act_case < 0)
        TEST_FAIL("unknown act_case_name '%s'", act_case_name);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_SAE);
    TEST_STEP("Start the station, not associated");
    CHECK_RC(onewifi_ts_sta_start(&ctx));

    TEST_STEP("Send the GAS Initial Request of case %s", act_case_name);
    send_body(&ctx, act_case);
    gas_read(&ctx, &g);
    onewifi_ts_outcome_get(&ctx, 1000, &out);
    onewifi_ts_outcome_log(&out);

    if (onewifi_ts_outcome_new_san(&out, &bad) > 0)
        TEST_VERDICT("AddressSanitizer %s in %s on a GAS request of %s",
                     bad->kind, bad->top, act_case_name);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d on a GAS request of %s",
                     out.exit_code, act_case_name);
    if (g.adv.n + g.bad.n + g.anqp.n + g.dpp.n == 0)
        TEST_VERDICT("trace.target-not-reached: get_gas_init_frame_evt_params "
                     "did not run");

    switch (act_case)
    {
        case ONEWIFI_TS_ACT_GAS_EMPTY:
        case ONEWIFI_TS_ACT_GAS_TOKEN:
            if (g.adv.n > 0)
                TEST_VERDICT("get_gas_init_frame_evt_params read the "
                             "advertisement element past a GAS request of "
                             "%d bytes",
                             act_case == ONEWIFI_TS_ACT_GAS_EMPTY ? 0 : 1);
            break;

        case ONEWIFI_TS_ACT_GAS_ADV0:
            if (g.anqp.n > 0)
                TEST_VERDICT("an ANQP request was accepted with an "
                             "advertisement element of 0 bytes");
            break;

        case ONEWIFI_TS_ACT_GAS_DPP6:
            if (g.dpp.n > 0)
                TEST_VERDICT("a DPP request was accepted from bytes past an "
                             "advertisement element of 6 bytes");
            break;

        case ONEWIFI_TS_ACT_GAS_ANQP:
            if (strcmp(g.anqp.all, "8;") != 0)
                TEST_VERDICT("a valid ANQP request did not reach its "
                             "handler");
            break;

        case ONEWIFI_TS_ACT_GAS_DPP:
            if (strcmp(g.dpp.all, "10;") != 0)
                TEST_VERDICT("a valid DPP request did not reach its handler");
            break;
    }
    /* a vendor element that is not DPP is ignored without a line */
    if ((act_case == ONEWIFI_TS_ACT_GAS_EMPTY ||
         act_case == ONEWIFI_TS_ACT_GAS_TOKEN ||
         act_case == ONEWIFI_TS_ACT_GAS_ADV0) && g.bad.n == 0)
        TEST_VERDICT("OneWifi did not reject a GAS request of %s",
                     act_case_name);

    TEST_STEP("Check that a valid ANQP request still reaches its handler");
    send_body(&ctx, ONEWIFI_TS_ACT_GAS_ANQP);
    gas_read(&ctx, &after);
    if (strcmp(after.anqp.all, "8;") != 0)
        TEST_VERDICT("a valid ANQP request did not reach its handler after "
                     "a GAS request of %s", act_case_name);
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
