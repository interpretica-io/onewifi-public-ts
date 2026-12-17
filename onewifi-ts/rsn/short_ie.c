/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RSN: an RSN element shorter than its version field
 *
 * device_associated() of the monitor of OneWifi copies the association
 * request of a new client into the stack object assoc_dev_data_t and runs
 * ie_parse_rsn() on each RSN element in it. Upstream ie_parse_rsn()
 * subtracts the 2 bytes of the version from the element length without a
 * check: an element of 0 or 1 byte leaves a size_t of nearly 2^64, and the
 * parser reads the suites, the AKM and the capabilities from the bytes
 * after the element (findings-intake F-1).
 *
 * The station adds the element of a case to its association request with
 * VENDOR_ELEM_ADD 13 and connects; hostapd uses the last RSN element, the
 * valid one of the station, so the association completes and only the
 * monitor reads the bad element. The test checks that the monitor ran on
 * the association (the trace), that OneWifi rejected the element with no
 * read past it, and that OneWifi still runs with no memory error.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "rsn/short_ie"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define CONNECT_MS  60000
#define ASSOC_MS    15000

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *vap;
    const char           *rsn_case_name;
    unsigned int          edge_cnt;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       shorter;
    onewifi_ts_seen       ver;
    onewifi_ts_seen       caps;
    onewifi_ts_seen       akm;
    onewifi_ts_seen       reject;
    const onewifi_ts_san *bad;
    te_string             hex = TE_STRING_INIT;
    char                  state[64] = "-";
    bool                  open_vap;
    bool                  assoc;
    int                   rsn_case;
    te_errno              conn_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(vap);
    TEST_GET_STRING_PARAM(rsn_case_name);
    TEST_GET_UINT_PARAM(edge_cnt);
    rsn_case = onewifi_ts_rsn_case_parse(rsn_case_name);
    if (rsn_case < 0)
        TEST_FAIL("unknown rsn_case_name '%s'", rsn_case_name);
    open_vap = strcmp(vap, "open") == 0;

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s with the VAP in mode %s",
              onewifi_ts_build_name(&ctx), vap);
    ONEWIFI_TS_DUT_START(&ctx, open_vap ? ONEWIFI_TS_VAP_OPEN :
                                          ONEWIFI_TS_VAP_SAE);
    TEST_STEP("Start the station");
    CHECK_RC(onewifi_ts_sta_start(&ctx));

    TEST_STEP("Add the elements of case %s to the association request",
              rsn_case_name);
    onewifi_ts_rsn_elems(rsn_case, edge_cnt, &hex);
    TEST_ARTIFACT("association request elements after the station's own: "
                  "%s", hex.ptr);
    CHECK_RC(onewifi_ts_sta_ok(&ctx, "VENDOR_ELEM_ADD 13 %s", hex.ptr));

    TEST_STEP("Connect");
    conn_rc = onewifi_ts_sta_connect(&ctx, open_vap ? ONEWIFI_TS_NET_OPEN :
                                                      ONEWIFI_TS_NET_SAE,
                                     CONNECT_MS, state);
    RING("station: %r, wpa_state %s", conn_rc, state);
    assoc = onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_ASSOC, ASSOC_MS);

    TEST_STEP("Read what the monitor did with the element");
    te_motivated_msleep(2000, "let OneWifi finish or fail the parse");
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_SHORT, 500, &shorter);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_VER, 500, &ver);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_CAPS, 500, &caps);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_AKM, 500, &akm);
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_RSN_REJECT, 500, &reject);
    TEST_ARTIFACT("trace: association %s; 'too short for the version' %u "
                  "(%s); bad version %u (%s); capabilities %u (%s); AKM %u (%s); "
                  "other rejects %u (%s)",
                  assoc ? "reached device_associated" : "not seen",
                  shorter.n, shorter.first, ver.n, ver.first, caps.n,
                  caps.all, akm.n, akm.all, reject.n, reject.all);

    /*
     * The most specific evidence first: a sanitizer report in the parser,
     * then the end of OneWifi, then what the parser logged it read.
     */
    if (onewifi_ts_outcome_new_san(&out, &bad) > 0)
        TEST_VERDICT("AddressSanitizer %s in %s on an RSN element of %s",
                     bad->kind, bad->top, rsn_case_name);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d on an RSN element of %s",
                     out.exit_code, rsn_case_name);
    if (!assoc)
        TEST_VERDICT("trace.target-not-reached: device_associated did not "
                     "run (station %s)", state);
    if (ver.n > 0)
        TEST_VERDICT("ie_parse_rsn read the RSN version past an element of "
                     "1 byte");
    if (strstr(caps.all, "0x18ac;") != NULL)
        TEST_VERDICT("ie_parse_rsn read the AKM and the capabilities past an "
                     "element of 0 bytes");

    switch (rsn_case)
    {
        case ONEWIFI_TS_RSN_VALID:
        case ONEWIFI_TS_RSN_LEN2:
            if (shorter.n > 0)
                TEST_VERDICT("OneWifi rejected an RSN element that holds "
                             "the version");
            if (caps.n == 0)
                TEST_VERDICT("trace.target-not-reached: ie_parse_rsn did not "
                             "parse the valid RSN element");
            break;

        default:
            if (shorter.n == 0)
            {
                /* the element of 0 bytes far or near the end of the stack
                 * object: the read went on and logged garbage or nothing */
                TEST_VERDICT("ie_parse_rsn parsed an RSN element shorter "
                             "than the version");
            }
            break;
    }

    TEST_STEP("Check that a client still connects");
    if (conn_rc != 0)
        TEST_VERDICT("the station did not connect after the element: "
                     "wpa_state %s", state);
    TEST_SUCCESS;

cleanup:
    te_string_free(&hex);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
