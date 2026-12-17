/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Race: configuration of the VAP while the HAL handles driver events
 *
 * The HAL keeps the interfaces of a radio in a hash map of OneWifi
 * (collection.c), and the map has one iterator for all its walks. The
 * netlink thread of the HAL looks up the interface of each driver event
 * with get_interface_by_if_index(), a walk of the map without a lock. The
 * main thread walks the same map when it creates a VAP. Upstream
 * hash_map_get_next() reads map->itr again after it checked it: when the
 * other thread ends its walk in between, the read gives NULL and OneWifi
 * crashes at address 8 (findings-intake F-4).
 *
 * The test sets the VAP open and back to WPA3-Personal a number of times.
 * Each configuration makes the HAL create the VAP again, and the driver
 * events of that run into the netlink thread. After each one it checks
 * that OneWifi still runs and that the VAP came up again (the trace). The
 * window of the crash is a few instructions wide, so the plain and ASan
 * builds seldom show it; the TSan build reports the race on map->itr
 * whether or not its timing ends in a crash (decision D-18).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "race/vap_cycles"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define VAP_UP_MS   15000

/* A function of collection.c that moves the iterator of a walk. */
static bool
walk_func(const char *func)
{
    return strcmp(func, "hash_map_get_first") == 0 ||
           strcmp(func, "hash_map_get_next") == 0;
}

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    unsigned int          cycles;
    unsigned int          done = 0;
    unsigned int          up = 0;
    unsigned int          i;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_seen       vap_up;
    const onewifi_ts_san *bad;
    te_errno              set_rc = 0;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(cycles);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_SAE);
    /* the VAP of the start is not the subject */
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_VAP_UP, 500, &vap_up);

    TEST_STEP("Set the VAP open and back to SAE %u times", cycles);
    for (i = 0; i < cycles * 2; i++)
    {
        set_rc = onewifi_ts_dut_set_vap(&ctx, i % 2 == 0 ?
                                              ONEWIFI_TS_VAP_OPEN :
                                              ONEWIFI_TS_VAP_SAE);
        if (onewifi_ts_wait_line(&ctx.ow, ONEWIFI_TS_L_VAP_UP, VAP_UP_MS))
            up++;
        if (!onewifi_ts_proc_alive(&ctx.ow) || set_rc != 0)
            break;
        done++;
    }
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    TEST_ARTIFACT("trace: %u of %u configurations applied, the VAP came "
                  "up %u times", done, cycles * 2, up);
    onewifi_ts_chart("onewifi-ts", "configurations", "VAP configurations "
                     "OneWifi survived", done);

    /*
     * TSan reports every race of OneWifi; the test is about the iterator
     * of the hash map only (decision D-18).
     */
    for (i = 0; i < out.n_san; i++)
    {
        if (strcmp(out.san[i].kind, "data race") == 0 &&
            walk_func(out.san[i].top) && walk_func(out.san[i].prev))
        {
            TEST_ARTIFACT("evidence: %s from %s against %s from %s",
                          out.san[i].top, out.san[i].top_from,
                          out.san[i].prev, out.san[i].prev_from);
            TEST_VERDICT("ThreadSanitizer data race between two walks of "
                         "one hash map while the VAP was set again");
        }
    }
    if (strcmp(san, "asan") == 0 &&
        onewifi_ts_outcome_new_san(&out, &bad) > 0)
        TEST_VERDICT("AddressSanitizer %s in %s while the VAP was set again",
                     bad->kind, bad->top);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d while the VAP was set "
                     "again", out.exit_code);
    if (set_rc != 0)
        TEST_VERDICT("OneWifi did not take a configuration of the VAP: %r",
                     set_rc);
    if (up == 0)
        TEST_VERDICT("trace.target-not-reached: the HAL did not create the "
                     "VAP again");
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
