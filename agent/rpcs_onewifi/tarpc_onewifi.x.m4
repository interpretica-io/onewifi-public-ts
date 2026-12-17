/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief RPC of the onewifi-ts agent library
 *
 * Add this file to the rpcxdr definitions of the engine platform and of the
 * agent platform (see conf/builder.conf).
 */

/* onewifi_radio_new(): make a mac80211_hwsim radio named name (generic
 * netlink family MAC80211_HWSIM, HWSIM_CMD_NEW_RADIO) and return its
 * radio id and the MAC address of its wiphy. */
struct tarpc_onewifi_radio_new_in {
    struct tarpc_in_arg common;

    string          name<>;
};

struct tarpc_onewifi_radio_new_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_int       radio_id;
    tarpc_int       wiphy;      /* index of the wiphy, as nl80211 has it */
    uint8_t         mac<>;
};

/* onewifi_radio_del(): remove the mac80211_hwsim radio of that name. */
struct tarpc_onewifi_radio_del_in {
    struct tarpc_in_arg common;

    string          name<>;
};

struct tarpc_onewifi_radio_del_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
};

/* onewifi_radio_give(): move the wiphy of a radio into the network
 * namespace of process pid (nl80211 SET_WIPHY_NETNS), then, in that
 * namespace, name its interface ifname, and make a bridge named bridge
 * when it is not empty. */
struct tarpc_onewifi_radio_give_in {
    struct tarpc_in_arg common;

    string          phy<>;
    tarpc_int       pid;
    string          ifname<>;
    string          bridge<>;
};

struct tarpc_onewifi_radio_give_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
};

/* onewifi_wpa_request(): send one command to the control interface socket
 * of wpa_supplicant at ctrl and return its reply. */
struct tarpc_onewifi_wpa_request_in {
    struct tarpc_in_arg common;

    string          ctrl<>;
    string          cmd<>;
    tarpc_int       timeout_ms;
};

struct tarpc_onewifi_wpa_request_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    string          reply<>;
};

/* onewifi_proc_owners(): the UIDs of every process, from /proc. */
struct tarpc_onewifi_bus_send_in {
    struct tarpc_in_arg common;

    tarpc_int       pid;        /* a process in the mount namespace to use */
    string          path<>;     /* the Unix socket, in that namespace */
    tarpc_uint      uid;        /* the user and group to send as */
    uint8_t         data<>;
};

struct tarpc_onewifi_bus_send_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
};

struct tarpc_onewifi_proc_entry {
    tarpc_int       pid;
    tarpc_uint      ruid;
    tarpc_uint      euid;
    tarpc_uint      suid;
    tarpc_uint      fsuid;
    string          name<>;
};

struct tarpc_onewifi_proc_owners_in {
    struct tarpc_in_arg common;
};

struct tarpc_onewifi_proc_owners_out {
    struct tarpc_out_arg common;

    tarpc_int       retval;
    tarpc_bool      no_proc;    /* the agent has no /proc */
    struct tarpc_onewifi_proc_entry procs<>;
};

program onewifi
{
    version ver0
    {
        RPC_DEF(onewifi_radio_new)
        RPC_DEF(onewifi_radio_del)
        RPC_DEF(onewifi_radio_give)
        RPC_DEF(onewifi_wpa_request)
        RPC_DEF(onewifi_proc_owners)
        RPC_DEF(onewifi_bus_send)
    } = 1;
} = 55;
