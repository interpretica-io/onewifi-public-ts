/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Race: clients of the he_bus broadcast socket
 *
 * The he_bus server of OneWifi keeps the clients of its broadcast socket
 * in a hash map. Upstream the broadcast server thread creates the map
 * after it starts, adds a client on connect, writes its component name and
 * removes it on close, while the unicast server thread looks a client up
 * in get_client_broadcast_fd() for each subscription. No lock is common
 * to the two threads (findings-intake F-6).
 *
 * The test starts the TSan build, connects to the broadcast socket as
 * user nobody a number of times, sends the initial message of a client
 * and closes, and sets the VAP between the clients, so OneWifi serves
 * subscriptions meanwhile. It fails on a data race in which one access
 * comes from get_client_broadcast_fd() (decision D-18).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "race/bus_clients"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

int
main(int argc, char **argv)
{
    const char        *build;
    const char        *san;
    unsigned int       clients;
    unsigned int       sent = 0;
    unsigned int       i;
    onewifi_ts_ctx     ctx;
    onewifi_ts_outcome out;
    te_dbuf            msg = TE_DBUF_INIT(0);
    char               name[32];
    te_errno           send_rc = 0;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(clients);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_SAE);

    TEST_STEP("Connect %u broadcast clients as user nobody", clients);
    for (i = 0; i < clients; i++)
    {
        te_dbuf_reset(&msg);
        te_snprintf(name, sizeof(name), "onewifi-ts-%u", i);
        onewifi_ts_bus_init_msg(name, &msg);
        send_rc = onewifi_ts_bus_broadcast_send(&ctx, &msg);
        if (send_rc != 0)
            break;
        sent++;
        if (i % 10 == 9 &&
            onewifi_ts_dut_set_vap(&ctx, (i / 10) % 2 == 0 ?
                                         ONEWIFI_TS_VAP_OPEN :
                                         ONEWIFI_TS_VAP_SAE) != 0)
            break;
    }
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: %u of %u broadcast clients sent their name", sent,
                  clients);

    for (i = 0; i < out.n_san; i++)
    {
        if (strcmp(out.san[i].kind, "data race") == 0 &&
            (strcmp(out.san[i].top_from, "get_client_broadcast_fd") == 0 ||
             strcmp(out.san[i].prev_from, "get_client_broadcast_fd") == 0))
        {
            TEST_ARTIFACT("evidence: %s from %s against %s from %s",
                          out.san[i].top, out.san[i].top_from,
                          out.san[i].prev, out.san[i].prev_from);
            TEST_VERDICT("ThreadSanitizer data race on the broadcast client "
                         "map of he_bus");
        }
    }
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d while broadcast clients "
                     "came and went", out.exit_code);
    if (send_rc != 0)
        TEST_VERDICT("trace.target-not-reached: a broadcast client could not "
                     "connect: %r", send_rc);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&msg);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
