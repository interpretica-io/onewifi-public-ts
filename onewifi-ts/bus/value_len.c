/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Bus: a he_bus value longer than the message that carries it
 *
 * OneWifi serves he_bus on Unix sockets of mode 0666 in /tmp. The server
 * allocates a message by the total length in its header and parses the
 * objects in it. Upstream convert_buffer_to_raw_data() copies the length
 * a value declares, or the size of a scalar type, without checking it
 * against the bytes left, so the parser reads past the heap buffer of the
 * message (findings-intake F-5).
 *
 * Case sub_short subscribes to an event OneWifi registers with a bytes
 * value that declares 8 bytes and carries none. A parser that refuses the
 * value must also keep the request from its handler: the handler copies
 * the 8 bytes of the subscription from the value it was given.
 *
 * The test sends one set request of a case to the unicast socket as user
 * nobody, from the mount namespace of the DUT, as any local process can.
 * It reads the summary line of the parser ("recv buff data len:<parsed>,
 * actual len:<length>"): a parse that took more bytes than the message
 * held read past it. Then it sends a valid request and checks that
 * OneWifi still parses it.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "bus/value_len"

#include "te_config.h"
#include <string.h>
#include "te_sleep.h"
#include "tapi_test.h"
#include "onewifi_ts.h"

#define PARSE_MS    3000

int
main(int argc, char **argv)
{
    const char           *build;
    const char           *san;
    const char           *bus_case_name;
    onewifi_ts_ctx        ctx;
    onewifi_ts_outcome    out;
    onewifi_ts_bus_parse  start;
    onewifi_ts_bus_parse  parse;
    onewifi_ts_bus_parse  after;
    onewifi_ts_seen       refused;
    const onewifi_ts_san *bad;
    te_dbuf               msg = TE_DBUF_INIT(0);
    te_dbuf               valid = TE_DBUF_INIT(0);
    te_string             hex = TE_STRING_INIT;
    size_t                i;
    int                   bus_case;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(bus_case_name);
    bus_case = onewifi_ts_bus_case_parse(bus_case_name);
    if (bus_case < 0)
        TEST_FAIL("unknown bus_case_name '%s'", bus_case_name);
    onewifi_ts_bus_msg(bus_case, &msg);
    onewifi_ts_bus_msg(ONEWIFI_TS_BUS_VALID, &valid);

    CHECK_RC(onewifi_ts_ctx_init(&ctx, build, san));
    TEST_STEP("Start %s", onewifi_ts_build_name(&ctx));
    ONEWIFI_TS_DUT_START(&ctx, ONEWIFI_TS_VAP_SAE);
    /* the bus traffic of the start is not the subject */
    CHECK_RC(onewifi_ts_bus_parse_read(&ctx.ow, msg.len, 500, &start));
    RING("he_bus at start: %u messages, %u parsed past their end",
         start.lines, start.past);

    TEST_STEP("Send the request of case %s as user nobody",
              bus_case_name);
    for (i = 0; i < msg.len; i++)
        te_string_append(&hex, "%02x", msg.ptr[i]);
    TEST_ARTIFACT("message of %zu bytes: %s", msg.len, te_string_value(&hex));
    CHECK_RC(onewifi_ts_bus_send(&ctx, &msg));

    TEST_STEP("Read what the he_bus parser did with it");
    te_motivated_msleep(2000, "let OneWifi finish or fail the parse");
    onewifi_ts_outcome_get(&ctx, 3000, &out);
    onewifi_ts_outcome_log(&out);
    CHECK_RC(onewifi_ts_bus_parse_read(&ctx.ow, msg.len, PARSE_MS, &parse));
    onewifi_ts_seen_read(&ctx.ow, ONEWIFI_TS_L_BUS_SHORT, 500, &refused);
    TEST_ARTIFACT("trace: %u messages parsed, %u past their end (%s); %u of "
                  "%zu bytes, the last parsed to %u; refused %u (%s)",
                  parse.lines, parse.past, parse.past_first, parse.ours,
                  msg.len, parse.ours_parsed, refused.n, refused.first);

    if (onewifi_ts_outcome_new_san(&out, &bad) > 0)
        TEST_VERDICT("AddressSanitizer %s in %s on a bus message of %s",
                     bad->kind, bad->top, bus_case_name);
    if (!out.running)
        TEST_VERDICT("OneWifi ended with status %d on a bus message of %s",
                     out.exit_code, bus_case_name);
    if (parse.ours == 0 && refused.n == 0)
        TEST_VERDICT("trace.target-not-reached: the he_bus parser did not "
                     "log the message");
    if (parse.past > 0)
        TEST_VERDICT("he_bus parsed a value past the end of a bus message "
                     "of %s", bus_case_name);
    if (bus_case == ONEWIFI_TS_BUS_VALID)
    {
        if (refused.n > 0 || parse.ours_parsed != msg.len)
            TEST_VERDICT("he_bus did not parse a valid bus message whole");
    }
    else if (refused.n == 0)
    {
        TEST_VERDICT("he_bus took a value longer than the bus message of %s",
                     bus_case_name);
    }

    TEST_STEP("Check that OneWifi still parses a valid request");
    CHECK_RC(onewifi_ts_bus_send(&ctx, &valid));
    CHECK_RC(onewifi_ts_bus_parse_read(&ctx.ow, valid.len, PARSE_MS,
                                       &after));
    if (after.ours == 0 || after.ours_parsed != valid.len)
        TEST_VERDICT("OneWifi did not parse a valid bus message after the "
                     "one of %s", bus_case_name);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&msg);
    te_dbuf_free(&valid);
    te_string_free(&hex);
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
