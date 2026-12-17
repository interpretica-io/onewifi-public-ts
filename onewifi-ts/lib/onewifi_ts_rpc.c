/** @file
 * @brief onewifi-ts: client side of the suite's agent RPC
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "ONEWIFI TS RPC"

#include "te_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "te_defs.h"
#include "te_errno.h"
#include "te_str.h"
#include "logger_api.h"
#include "tapi_rpc_internal.h"
#include "tarpc.h"
#include "onewifi_ts.h"

/* Radio and namespace calls take milliseconds; the margin is for the RPC
 * itself. */
#define RPC_BASE_MS     10000

te_errno
rpc_onewifi_radio_new(rcf_rpc_server *rpcs, const char *name, int *radio_id,
                      int *wiphy, uint8_t mac[6])
{
    tarpc_onewifi_radio_new_in  in;
    tarpc_onewifi_radio_new_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.name = (char *)name;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "onewifi_radio_new", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_radio_new, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, onewifi_radio_new, "%s", "%r radio=%d wiphy=%d", name,
                 out.retval, out.radio_id, out.wiphy);
    if (out.retval == 0)
    {
        if (out.mac.mac_len != 6)
        {
            ERROR("onewifi_radio_new: %u bytes of MAC", out.mac.mac_len);
            return TE_RC(TE_TAPI, TE_EPROTO);
        }
        memcpy(mac, out.mac.mac_val, 6);
        *radio_id = out.radio_id;
        *wiphy = out.wiphy;
    }
    RETVAL_TE_ERRNO(onewifi_radio_new, out.retval);
}

te_errno
rpc_onewifi_radio_del(rcf_rpc_server *rpcs, const char *name)
{
    tarpc_onewifi_radio_del_in  in;
    tarpc_onewifi_radio_del_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.name = (char *)name;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "onewifi_radio_del", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_radio_del, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, onewifi_radio_del, "%s", "%r", name, out.retval);
    RETVAL_TE_ERRNO(onewifi_radio_del, out.retval);
}

te_errno
rpc_onewifi_radio_give(rcf_rpc_server *rpcs, const char *phy, int pid,
                       const char *ifname, const char *bridge)
{
    tarpc_onewifi_radio_give_in  in;
    tarpc_onewifi_radio_give_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.phy = (char *)phy;
    in.pid = pid;
    in.ifname = (char *)ifname;
    in.bridge = (char *)bridge;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "onewifi_radio_give", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_radio_give, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, onewifi_radio_give, "%s to PID %d as %s, bridge '%s'",
                 "%r", phy, pid, ifname, bridge, out.retval);
    RETVAL_TE_ERRNO(onewifi_radio_give, out.retval);
}

te_errno
rpc_onewifi_bus_send(rcf_rpc_server *rpcs, int pid, const char *path,
                     unsigned int uid, const uint8_t *data, size_t len)
{
    tarpc_onewifi_bus_send_in  in;
    tarpc_onewifi_bus_send_out out;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.pid = pid;
    in.path = (char *)path;
    in.uid = uid;
    in.data.data_val = (uint8_t *)data;
    in.data.data_len = len;

    rpcs->timeout = RPC_BASE_MS;
    rcf_rpc_call(rpcs, "onewifi_bus_send", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_bus_send, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, onewifi_bus_send, "%zu bytes to %s of PID %d as %u",
                 "%r", len, path, pid, uid, out.retval);
    RETVAL_TE_ERRNO(onewifi_bus_send, out.retval);
}

te_errno
rpc_onewifi_wpa_request(rcf_rpc_server *rpcs, const char *ctrl,
                        const char *cmd, int timeout_ms, te_string *reply)
{
    tarpc_onewifi_wpa_request_in  in;
    tarpc_onewifi_wpa_request_out out;
    char                          cmd_head[96];
    char                          reply_head[256];

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.ctrl = (char *)ctrl;
    in.cmd = (char *)cmd;
    in.timeout_ms = timeout_ms;

    rpcs->timeout = RPC_BASE_MS + timeout_ms;
    rcf_rpc_call(rpcs, "onewifi_wpa_request", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_wpa_request, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    /* the command can carry a frame of hundreds of bytes: log the heads */
    snprintf(cmd_head, sizeof(cmd_head), "%s", cmd);
    snprintf(reply_head, sizeof(reply_head), "%s",
                out.reply != NULL ? out.reply : "");
    TAPI_RPC_LOG(rpcs, onewifi_wpa_request, "%s: %s%s", "%r '%s'", ctrl,
                 cmd_head, strlen(cmd) >= sizeof(cmd_head) ? "..." : "",
                 out.retval, reply_head);
    if (out.retval == 0 && reply != NULL)
        te_string_append(reply, "%s", out.reply != NULL ? out.reply : "");
    RETVAL_TE_ERRNO(onewifi_wpa_request, out.retval);
}

te_errno
rpc_onewifi_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                        onewifi_ts_proc_owner **procs, size_t *n)
{
    tarpc_onewifi_proc_owners_in  in;
    tarpc_onewifi_proc_owners_out out;
    onewifi_ts_proc_owner        *res = NULL;
    size_t                        i;

    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));

    rcf_rpc_call(rpcs, "onewifi_proc_owners", &in, &out);
    CHECK_RETVAL_VAR_ERR_COND(onewifi_proc_owners, out.retval, false,
                              TE_RC(TE_TAPI, TE_ECORRUPTED), false);
    TAPI_RPC_LOG(rpcs, onewifi_proc_owners, "", "%r no_proc=%d n=%u",
                 out.retval, out.no_proc, out.procs.procs_len);

    *no_proc = out.no_proc;
    *n = 0;
    if (out.procs.procs_len > 0)
    {
        res = calloc(out.procs.procs_len, sizeof(*res));
        if (res == NULL)
            return TE_RC(TE_TAPI, TE_ENOMEM);
        for (i = 0; i < out.procs.procs_len; i++)
        {
            const tarpc_onewifi_proc_entry *e = &out.procs.procs_val[i];

            res[i].pid = e->pid;
            res[i].ruid = e->ruid;
            res[i].euid = e->euid;
            res[i].suid = e->suid;
            res[i].fsuid = e->fsuid;
            te_strlcpy(res[i].name, e->name != NULL ? e->name : "",
                       sizeof(res[i].name));
        }
        *n = out.procs.procs_len;
    }
    *procs = res;
    RETVAL_TE_ERRNO(onewifi_proc_owners, out.retval);
}
