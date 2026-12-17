/** @file
 * @brief onewifi-ts suite epilogue
 *
 * Every test removes its containers and radios. The epilogue removes the
 * ones a test left behind when it was killed.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "epilogue"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "onewifi_ts.h"

int
main(int argc, char **argv)
{
    onewifi_ts_ctx ctx;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_STEP("Remove the containers and radios of the DUT and of the station");
    CHECK_RC(onewifi_ts_ctx_init(&ctx, "vuln", "plain"));
    CHECK_RC(onewifi_ts_leftovers_remove(&ctx));
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
