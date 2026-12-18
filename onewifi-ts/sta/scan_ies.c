/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief STA: malformed elements in the scan results of the backhaul
 *
 * The backhaul station of an EasyMesh node scans for the SSID of the
 * backhaul, and scan_info_handler() of rdk-wifi-hal parses the elements
 * of each BSS with parse_ies() and the parsers of its table. parse_ies()
 * takes an element while the bytes left are not fewer than its length
 * field, without the 2 bytes of its header, so the last element may end
 * 2 bytes past the elements (findings-intake H-3). The parser of EHT
 * Operation reads its second byte before it checks the length (H-4).
 *
 * The station container of the attacker runs hostapd with the SSID of
 * the backhaul. hostapd puts its vendor elements, any bytes the test
 * sets, in the Probe Responses it builds, and nl80211 sends those frames
 * as they are: the node takes them in its active scan. The beacon goes
 * through the element check of nl80211, which refuses malformed elements,
 * so the beacon keeps the elements it had.
 *
 * @p elems selects the elements (onewifi_ts_scan_case). The case
 * "trunc_ssid" ends the elements with an SSID element that holds the 13
 * bytes of the backhaul SSID and declares 15. It runs with a vendor
 * element of 3 to 6 bytes in front, so one of the four ends the elements
 * on a 4-byte boundary of the netlink message, where the bytes after them
 * are the header of the next attribute and not padding. The SSID the HAL
 * gives OneWifi then shows the bytes past the elements.
 *
 * The trace is the statistics log of the HAL, where scan_info_handler()
 * writes each BSS of a scan with the SSID it parsed. cfg80211 keeps the
 * elements of the last Probe Response of a BSS as its elements, so the
 * scan result of the AP has the elements of the test even though its
 * beacon does not. The test checks that the HAL parsed a scan result of
 * the AP after the change (the trace), that OneWifi has no
 * memory error and still runs, and for "trunc_ssid" that the SSID of the
 * BSS is the 13 bytes of the element.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "sta/scan_ies"

#include "te_config.h"
#include <ctype.h>
#include <string.h>
#include "te_sleep.h"
#include "te_str.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define AP_UP_MS        30000
/* the node scans every 7 s: two scans and some */
#define SCAN_MS         20000

/*
 * The SSID of the BSS @p bssid in a trace line of the scan of the HAL
 * ("<bssid> rssi:... ssid:<SSID>"); false for a line of another BSS.
 */
static bool
scan_ssid(const char *line, const char *bssid, char *ssid, size_t size)
{
    const char *p = strstr(line, " ssid:");
    size_t      len;

    if (strncmp(line, bssid, strlen(bssid)) != 0 || p == NULL)
        return false;
    p += strlen(" ssid:");
    len = strlen(p);
    if (len >= size)
        len = size - 1;
    memcpy(ssid, p, len);
    ssid[len] = '\0';
    return true;
}

/* the elements for the trace: the hex, or its length when it is long */
static void
elems_show(const te_string *hex, te_string *out)
{
    if (hex->len <= 64)
        te_string_append(out, "%s", te_string_value(hex));
    else
        te_string_append(out, "%zu bytes", hex->len / 2);
}

/* the SSID with each byte that is not printable as \xNN */
static void
ssid_show(const char *ssid, te_string *out)
{
    for (; *ssid != '\0'; ssid++)
    {
        if (isprint((unsigned char)*ssid) && *ssid != '\\')
            te_string_append(out, "%c", *ssid);
        else
            te_string_append(out, "\\x%02x", (uint8_t)*ssid);
    }
}

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *elems;
    int                   scan_case;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       seen;
    const onewifi_ts_san *bad = NULL;
    te_string             hex = TE_STRING_INIT;
    te_string             trace = TE_STRING_INIT;
    te_string             past = TE_STRING_INIT;
    unsigned int          rounds;
    unsigned int          r;
    unsigned int          i;
    unsigned int          scans = 0;
    char                  bssid[18];
    char                  ssid[64];
    unsigned int          refused = 0;
    bool                  beacon;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(elems);
    scan_case = onewifi_ts_scan_case_parse(elems);
    if (scan_case < 0)
        TEST_FAIL("unknown elems '%s'", elems);
    rounds = scan_case == ONEWIFI_TS_SCAN_TRUNC_SSID ? 4 : 1;

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s as an EasyMesh node", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_MESH_STA);
    TEST_STEP("Start an AP with the backhaul SSID and wait for it in a scan "
              "of the node");
    CHECK_RC(onewifi_ts_ap_start(&ctx, ONEWIFI_TS_AP_ROGUE, AP_UP_MS));
    te_snprintf(bssid, sizeof(bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
                ctx.att_mac[0], ctx.att_mac[1], ctx.att_mac[2],
                ctx.att_mac[3], ctx.att_mac[4], ctx.att_mac[5]);
    if (!onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_HAL_BSS, SCAN_MS * 3))
        TEST_VERDICT("trace.target-not-reached: the AP is not in a scan of "
                     "the node");

    for (r = 0; r < rounds; r++)
    {
        te_string_reset(&hex);
        if (rounds > 1)
        {
            /* a vendor element of 3 + r bytes in front */
            te_string_append(&hex, "dd%02x0050f2", 3 + r);
            for (i = 0; i < r; i++)
                te_string_append(&hex, "00");
        }
        onewifi_ts_scan_elems(scan_case, &hex);
        TEST_STEP("Give the Probe Responses of the AP the elements %s",
                  te_string_value(&hex));
        CHECK_RC(onewifi_ts_ap_set_elems(&ctx, te_string_value(&hex),
                                         &beacon));
        if (!beacon)
            refused++;
        /* the scan results that are already on their way */
        te_motivated_msleep(1000, "let a scan in progress end");
        onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_BSS, 100, &seen);

        onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_HAL_BSS, SCAN_MS, &seen);
        if (seen.n == 0 || !scan_ssid(seen.last, bssid, ssid, sizeof(ssid)))
        {
            te_string_append(&trace, "%s[elements ", r > 0 ? " " : "");
            elems_show(&hex, &trace);
            te_string_append(&trace, ", beacon %s: no scan result of the "
                             "AP]", beacon ? "took them" : "refused them");
            continue;
        }
        scans++;
        te_string_append(&trace, "%s[elements ", r > 0 ? " " : "");
        elems_show(&hex, &trace);
        te_string_append(&trace, ", beacon %s: %u scan results, SSID ",
                         beacon ? "took them" : "refused them", seen.n);
        ssid_show(ssid, &trace);
        te_string_append(&trace, "]");
        if (scan_case == ONEWIFI_TS_SCAN_TRUNC_SSID &&
            strcmp(ssid, ONEWIFI_TS_BACKHAUL_SSID) != 0)
        {
            te_string_append(&past, "%s", past.len > 0 ? ", " : "");
            ssid_show(ssid, &past);
        }
    }

    TEST_STEP("Read how OneWifi took the scans");
    te_motivated_msleep(3000, "let a late report or the end of OneWifi show");
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: %s; SSIDs past the elements: %s",
                  te_string_value(&trace),
                  past.len > 0 ? te_string_value(&past) : "none");

    /*
     * The SSID first: on the upstream HAL the growing elements also bring
     * the report of H-1 in nl80211_connect_sta (sta/backhaul_ies).
     */
    if (past.len > 0)
        TEST_VERDICT("The HAL took bytes past the elements of a BSS into its "
                     "SSID");
    for (i = 0; i < out.n_san && bad == NULL; i++)
    {
        if (!onewifi_ts_san_at_start(&out.san[i]) &&
            strcmp(out.san[i].top, "json_parse_string") != 0)
            bad = &out.san[i];
    }
    if (bad != NULL)
        TEST_VERDICT("AddressSanitizer %s in %s from %s when a scan result "
                     "of the backhaul has the elements %s", bad->kind,
                     bad->top, bad->top_from, elems);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d when a scan result of the "
                     "backhaul has the elements %s", out.exit_code, elems);
    if (scans == 0)
        TEST_VERDICT("trace.target-not-reached: no scan of the node took "
                     "the elements %s", elems);
    if (refused > 0 && scan_case == ONEWIFI_TS_SCAN_VALID)
        TEST_VERDICT("nl80211 refused the beacon with valid elements");
    TEST_SUCCESS;

cleanup:
    te_string_free(&hex);
    te_string_free(&trace);
    te_string_free(&past);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
