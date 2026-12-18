/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief STA: the default passphrase of the backhaul station
 *
 * When OneWifi makes the default configuration of the backhaul station of
 * an EasyMesh node, init_vap_config_default() reads the default SSID and
 * passphrase from the HAL into buffers of 128 bytes. On BPI the HAL reads
 * the passphrase from /nvram/EasymeshCfg.json with json_parse_string() and
 * a length of 129: strncpy() pads the copy with zeros to that length and
 * writes 129 bytes, whatever the passphrase (findings-intake H-8).
 *
 * The test starts OneWifi as a node, runs an AP with the backhaul SSID,
 * and checks that the node connects to it with the SSID it read from the
 * same file next to the passphrase (the trace), with no memory error.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sta/node_start"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define AP_UP_MS        30000
#define CONNECT_MS      90000

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       conn;
    unsigned int          i;
    bool                  reached;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s as an EasyMesh node", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_MESH_STA);
    TEST_STEP("Start an AP with the backhaul SSID on the station");
    CHECK_RC(onewifi_ts_ap_start(&ctx, ONEWIFI_TS_AP_ROGUE, AP_UP_MS));

    TEST_STEP("Wait for a connect of the node with its default SSID");
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_EXT_CONNECT, CONNECT_MS,
                         &conn);
    reached = strncmp(conn.first, "ssid:" ONEWIFI_TS_BACKHAUL_SSID " ",
                      strlen("ssid:" ONEWIFI_TS_BACKHAUL_SSID " ")) == 0;
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: %u connects of the node (%s)", conn.n, conn.all);

    for (i = 0; i < out.n_san; i++)
    {
        if (strcmp(out.san[i].top, "json_parse_string") == 0)
            TEST_VERDICT("AddressSanitizer %s in json_parse_string from %s "
                         "when a node reads its default passphrase",
                         out.san[i].kind, out.san[i].top_from);
    }
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d as an EasyMesh node",
                     out.exit_code);
    if (!reached)
        TEST_VERDICT("trace.target-not-reached: the node did not connect to "
                     "the AP with its default SSID");
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
