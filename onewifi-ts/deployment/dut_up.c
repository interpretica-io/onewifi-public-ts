/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: OneWifi comes up as RDK-B runs it
 *
 * A fresh container with the /nvram of the build set and a mac80211_hwsim
 * radio named wlan0 in it, bridged to brlan0 as InterfaceMap.json says.
 * OneWifi must bring the private VAP up, take the VAP configuration of the
 * test over the webconfig bus as the cloud and the WebUI do (decision D-6),
 * bring the VAP up again with it, and still run with no memory error a few
 * seconds later. The test starts OneWifi once: a start that ends in a crash
 * is its result (findings-intake F-4), where the other tests try again.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/dut_up"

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
    const char        *vap;
    onewifi_ts_ctx     ctx;
    onewifi_ts_outcome out;
    te_string          reports = TE_STRING_INIT;
    unsigned int       i;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(vap);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));

    /* the start is the subject here: no second try (F-4, D-13) */
    ctx.start_retries = 0;

    TEST_STEP("Start %s with the VAP in mode %s",
              onewifi_ts_build_name(&ctx), vap);
    ONEWIFI_TS_DUT_START(&ctx, strcmp(vap, "open") == 0 ?
                               ONEWIFI_TS_VAP_OPEN : ONEWIFI_TS_VAP_SAE);

    TEST_STEP("Check that OneWifi still runs with no memory error");
    onewifi_ts_outcome_get(&ctx, 0, &out);
    onewifi_ts_outcome_log(&out);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d after the start",
                     out.exit_code);
    /* The reports in the order of the start, which does not change: one
     * verdict TRC can match (findings-intake F-3). */
    for (i = 0; i < out.n_san; i++)
        te_string_append(&reports, "%s%s in %s", i == 0 ? "" : "; ",
                         out.san[i].kind, out.san[i].top);
    if (out.n_san > 0)
        TEST_VERDICT("AddressSanitizer at start: %s", reports.ptr);
    TEST_SUCCESS;

cleanup:
    te_string_free(&reports);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
