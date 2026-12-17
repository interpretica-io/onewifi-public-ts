/** @file
 * @brief onewifi-ts suite prologue
 *
 * Check the agent topology: the IUT role (the radio and the container of
 * the DUT) and the ATT role (the radio and the container of the station)
 * resolve to running agents, both as root. Check that Docker answers on
 * both and that mac80211_hwsim makes and deletes a radio (decision D-3).
 * Make the directory of the station's control socket on the ATT agent.
 * Log the topology.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "prologue"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include "tapi_test.h"
#include "tapi_rpc_unistd.h"
#include "onewifi_ts.h"

#define PROBE_PHY   "owts-probe"

int
main(int argc, char **argv)
{
    onewifi_ts_ctx     ctx;
    tapi_container_opt opt = tapi_container_default_opt;
    tarpc_uid_t        iut_uid;
    tarpc_uid_t        att_uid;
    uint8_t            mac[6];
    int                radio_id = -1;
    int                wiphy = -1;
    te_errno           probe_rc;

    memset(&ctx, 0, sizeof(ctx));
    TEST_START;
    TEST_STEP("Resolve the agents by role");
    CHECK_RC(onewifi_ts_ctx_init(&ctx, "vuln", "plain"));

    TEST_STEP("Check who each agent runs as");
    iut_uid = rpc_geteuid(ctx.iut);
    att_uid = rpc_geteuid(ctx.att);
    TEST_ARTIFACT("topology: IUT -> %s (euid %u: radio %s, container %s "
                  "with OneWifi); ATT -> %s (euid %u: radio %s, container "
                  "%s with wpa_supplicant, control socket in %s); both "
                  "local; build set %s; image %s",
                  ctx.iut_ta, (unsigned)iut_uid, ONEWIFI_TS_PHY_AP,
                  ONEWIFI_TS_DUT, ctx.att_ta, (unsigned)att_uid,
                  ONEWIFI_TS_PHY_STA, ONEWIFI_TS_STA, ONEWIFI_TS_CTRL_DIR,
                  ctx.root, ctx.image);
    if (iut_uid != 0 || att_uid != 0)
        TEST_FAIL("both agents must run as root: they drive Docker and "
                  "move radios between network namespaces");

    TEST_STEP("Check that Docker answers on both agents");
    if (!tapi_container_available(ctx.iut_factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s", ctx.iut_ta);
    if (!tapi_container_available(ctx.att_factory, &opt, 30000))
        TEST_FAIL("Docker does not answer on %s", ctx.att_ta);

    TEST_STEP("Make and delete a mac80211_hwsim radio on the IUT agent");
    probe_rc = rpc_onewifi_radio_new(ctx.iut, PROBE_PHY, &radio_id, &wiphy,
                                     mac);
    if (TE_RC_GET_ERROR(probe_rc) == TE_ENOENT)
        TEST_FAIL("mac80211_hwsim is not loaded on %s: load it with "
                  "radios=0 (docs/topology.md)", ctx.iut_ta);
    CHECK_RC(probe_rc);
    CHECK_RC(rpc_onewifi_radio_del(ctx.iut, PROBE_PHY));
    RING("mac80211_hwsim made radio %d, wiphy %d "
         "(%02x:%02x:%02x:%02x:%02x:%02x)", radio_id, wiphy, mac[0], mac[1],
         mac[2], mac[3], mac[4], mac[5]);

    TEST_STEP("Make %s on the ATT agent", ONEWIFI_TS_CTRL_DIR);
    RPC_AWAIT_ERROR(ctx.att);
    if (rpc_mkdir(ctx.att, ONEWIFI_TS_CTRL_DIR, RPC_S_IRWXU) != 0 &&
        RPC_ERRNO(ctx.att) != RPC_EEXIST)
        TEST_FAIL("cannot make %s on %s", ONEWIFI_TS_CTRL_DIR, ctx.att_ta);
    TEST_SUCCESS;

cleanup:
    onewifi_ts_ctx_fini(&ctx);
    TEST_END;
}
