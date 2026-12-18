/** @file
 * @brief onewifi-ts: helpers shared by the tests
 *
 * Four parts:
 *
 * - the context: the Test Agents by role, the build under test, the DUT
 *   container with OneWifi on a radio of its own, and the station
 *   container with wpa_supplicant on another radio (tsf-container,
 *   decision D-2; mac80211_hwsim, decision D-3);
 * - the log lines of OneWifi the tests read (decision D-10);
 * - the station: the control interface of wpa_supplicant (decision D-7);
 * - the elements and action frames the tests send, built on the engine
 *   (pure logic, no I/O), see onewifi_ts_frames.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#ifndef __ONEWIFI_TS_H__
#define __ONEWIFI_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_string.h"
#include "te_dbuf.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Containers of the DUT and of the station. */
#define ONEWIFI_TS_DUT          "onewifi-ts-dut"
#define ONEWIFI_TS_STA          "onewifi-ts-sta"
/** mac80211_hwsim radios of the DUT and of the station. */
#define ONEWIFI_TS_PHY_AP       "owts-ap"
#define ONEWIFI_TS_PHY_STA      "owts-sta"
/**
 * Control socket directory of the station: the same path on the host and
 * in the station container, so the address of a reply means the same
 * file on both sides (decision D-7).
 */
#define ONEWIFI_TS_CTRL_DIR     "/run/onewifi-ts"
/** The VAP under test, its SSID and channel (harness/nvram). */
#define ONEWIFI_TS_VAP          "private_ssid_2g"
#define ONEWIFI_TS_SSID         "onewifi-ts"
#define ONEWIFI_TS_FREQ         2437

/** Networks of the station configuration (harness/sta.conf.in). */
#define ONEWIFI_TS_NET_SAE      0
#define ONEWIFI_TS_NET_OPEN     1
/*
 * The mesh backhaul station of an EasyMesh node: the SSID rdk-wifi-hal
 * reads from /nvram/EasymeshCfg.json for it, and its VAP. OneWifi takes
 * a VAP index below the number of radios times 8 only, so the index of
 * the BPI map (14) does not fit one radio: 7 does (decision D-19).
 */
#define ONEWIFI_TS_BACKHAUL_SSID    "Mesh_Backhaul"
#define ONEWIFI_TS_STA_VAP          "mesh_sta_2g"
#define ONEWIFI_TS_STA_VAP_INDEX    7

/** Lines of OneWifi the tests read (D-10). */
typedef enum onewifi_ts_line {
    ONEWIFI_TS_L_VAP_UP = 0,    /**< the HAL brought the VAP up */
    ONEWIFI_TS_L_CONF,          /**< a VAP subdoc decoded */
    ONEWIFI_TS_L_SAN,           /**< the lines of a sanitizer report:
                                     the kind, the stack frames and the
                                     lines that end a stack */
    ONEWIFI_TS_L_ASSOC,         /**< device_associated reached the IEs */
    ONEWIFI_TS_L_RSN_CIPHER,    /**< ie_parse_rsn: pairwise cipher */
    ONEWIFI_TS_L_RSN_AKM,       /**< ie_parse_rsn: key management */
    ONEWIFI_TS_L_RSN_CAPS,      /**< ie_parse_rsn: RSN capabilities */
    ONEWIFI_TS_L_RSN_VER,       /**< ie_parse_rsn: a version not 1 */
    ONEWIFI_TS_L_RSN_SHORT,     /**< ie_parse_rsn: no room for the
                                     version (the fix) */
    ONEWIFI_TS_L_RSN_REJECT,    /**< ie_parse_rsn: a count or length the
                                     parser refused */
    ONEWIFI_TS_L_ACT_SHORT,     /**< mgmt_wifi_frame_recv: an action
                                     frame without a category */
    ONEWIFI_TS_L_PUB_SHORT,     /**< a public action frame without an
                                     action field (the fix) */
    ONEWIFI_TS_L_GAS_ADV,       /**< the Advertisement Protocol element
                                     of a GAS request, as read */
    ONEWIFI_TS_L_GAS_BAD,       /**< a GAS request refused */
    ONEWIFI_TS_L_GAS_ANQP,      /**< a GAS request taken as ANQP */
    ONEWIFI_TS_L_GAS_DPP,       /**< a GAS request taken as DPP */
    ONEWIFI_TS_L_BUS_LEN,       /**< he_bus parsed a message: the bytes it
                                     parsed and the length of the message */
    ONEWIFI_TS_L_BUS_SHORT,     /**< he_bus refused a value longer than
                                     the rest of the message (fixed) */
    ONEWIFI_TS_L_EXT_SCAN,      /**< the mesh station scans for its
                                     backhaul */
    ONEWIFI_TS_L_EXT_CONNECT,   /**< the mesh station connects to a BSS
                                     of the scan */
    ONEWIFI_TS_L_HAL_CONNECT,   /**< nl80211_connect_sta() got past the
                                     current BSS of the connect */
    ONEWIFI_TS_L_EXT_STATE,     /**< the new connection state of the mesh
                                     station */
    ONEWIFI_TS_L_EXT_SCAN_AP,   /**< a BSS with the backhaul SSID in a
                                     scan of the mesh station, as the HAL
                                     parsed it */
    ONEWIFI_TS_L_HAL_MLE,       /**< the HAL found a Multi-Link element in
                                     the IEs of the backhaul BSS */
    ONEWIFI_TS_L_HAL_BSS,       /**< a BSS of a scan with its SSID, as
                                     scan_info_handler() parsed it (the
                                     statistics log of the HAL) */
    ONEWIFI_TS_L_HAL_NO_MGMT,   /**< the HAL did not set the station up:
                                     the kernel refused a registration for
                                     management frames */
    ONEWIFI_TS_L_HAL_AUTH_ERR,  /**< the kernel refused the authentication
                                     request of the HAL: its error */
    ONEWIFI_TS_L_HAL_EAPOL_ERR, /**< the HAL could not send an EAPOL frame
                                     of the station: the error */
    ONEWIFI_TS_L_AP_EVENT,      /**< hostapd: an event of a station of
                                     the AP */
    ONEWIFI_TS_L_NUM
} onewifi_ts_line;

/** A program in a container. */
typedef struct onewifi_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[ONEWIFI_TS_L_NUM];
    char                 name[64];
} onewifi_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct onewifi_ts_seen {
    unsigned int n;             /**< lines */
    char         first[160];    /**< the first one */
    char         last[160];     /**< the last one */
    char         all[512];      /**< all of them, each followed by ';',
                                     as far as they fit */
} onewifi_ts_seen;

/** One sanitizer report: its kind and the function at its top. */
typedef struct onewifi_ts_san {
    char        kind[64];
    char        top[128];
    char        top_from[64];   /**< the caller of top */
    char        prev[128];      /**< TSan: the first frame of the other
                                     access, or "" */
    char        prev_from[64];  /**< the caller of prev */
    int         state;          /**< parser state, internal */
} onewifi_ts_san;

#define ONEWIFI_TS_MAX_SAN 32

/** How OneWifi ended up after a test. */
typedef struct onewifi_ts_outcome {
    bool            running;
    int             exit_code;  /**< exit status when not running, or -1 */
    unsigned int    n_san;      /**< sanitizer reports, in order, one per
                                     kind and top frame */
    unsigned int    n_san_all;  /**< every report, with the repeats */
    onewifi_ts_san  san[ONEWIFI_TS_MAX_SAN];
} onewifi_ts_outcome;

/** Security of the VAP under test. */
typedef enum onewifi_ts_vap_mode {
    ONEWIFI_TS_VAP_SAE = 0,     /**< WPA3-Personal, as deployed */
    ONEWIFI_TS_VAP_OPEN,        /**< open, as a hotspot or a guest VAP */
    ONEWIFI_TS_VAP_MESH_STA,    /**< no AP: OneWifi as an EasyMesh node,
                                     whose backhaul station scans for
                                     ONEWIFI_TS_BACKHAUL_SSID */
} onewifi_ts_vap_mode;

/** Test context. */
typedef struct onewifi_ts_ctx {
    char                iut_ta[64];     /**< DUT radio and container */
    char                att_ta[64];     /**< station radio and container */
    rcf_rpc_server     *iut;
    rcf_rpc_server     *att;
    tapi_job_factory_t *iut_factory;
    tapi_job_factory_t *att_factory;
    char                build[8];       /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                root[256];      /**< ONEWIFI_TS_BUILD */
    char                image[128];     /**< ONEWIFI_TS_IMAGE */
    tapi_container     *dut;
    tapi_container     *sta;
    onewifi_ts_proc     ow;             /**< OneWifi */
    onewifi_ts_proc     wpas;           /**< wpa_supplicant */
    bool                ap_radio;
    bool                sta_radio;
    uint8_t             ap_mac[6];      /**< BSSID of the VAP */
    uint8_t             att_mac[6];     /**< address of the station radio,
                                             the BSSID of its AP */
    char                ctrl[128];      /**< control socket of the station */
    int                 dut_pid;        /**< PID of the DUT container */
    unsigned int         start_retries; /**< starts of OneWifi to try again
                                             when it ends while it starts
                                             (F-4, D-13); 1 by default */
    int                  start_status;  /**< exit status of OneWifi when it
                                             ended while it started, or -1 */
} onewifi_ts_ctx;

/**
 * Resolve the agents by role (TE_ONEWIFI_TA_IUT, TE_ONEWIFI_TA_ATT),
 * create the RPC servers and the job factories, and select the build.
 *
 * @param ctx       Context to fill.
 * @param build     OneWifi: "vuln" (upstream) or "fixed".
 * @param san       "asan" or "plain".
 */
extern te_errno onewifi_ts_ctx_init(onewifi_ts_ctx *ctx, const char *build,
                                    const char *san);

/** Stop the programs, remove the containers and the radios. */
extern void onewifi_ts_ctx_fini(onewifi_ts_ctx *ctx);

/** Path of a file of the build set. */
extern void onewifi_ts_path(const onewifi_ts_ctx *ctx, const char *rel,
                            char *buf, size_t size);

/**
 * Remove the containers and the radios a killed test left: the DUT and
 * station containers by name, then the radios of both roles.
 */
extern te_errno onewifi_ts_leftovers_remove(onewifi_ts_ctx *ctx);

/**
 * Start the DUT, or end the test with a verdict when OneWifi ended while
 * it started (TE_ECHILD from onewifi_ts_dut_start()).
 */
#define ONEWIFI_TS_DUT_START(ctx_, mode_) \
    do {                                                                  \
        te_errno owts_rc_ = onewifi_ts_dut_start((ctx_), (mode_));        \
                                                                          \
        if (TE_RC_GET_ERROR(owts_rc_) == TE_ECHILD)                       \
            TEST_VERDICT("OneWifi ended with status %d while it started", \
                         (ctx_)->start_status);                           \
        CHECK_RC(owts_rc_);                                               \
    } while (0)

/**
 * Start the DUT: a radio, a fresh container with the /nvram of the build
 * set, OneWifi in it until the HAL brings the VAP up, then the VAP set to
 * @p mode with SSID ONEWIFI_TS_SSID through the webconfig bus, as the DML
 * of RDK-B sets it.
 */
extern te_errno onewifi_ts_dut_start(onewifi_ts_ctx *ctx,
                                     onewifi_ts_vap_mode mode);

/** Start the station: a radio, a container, wpa_supplicant in it. */
/**
 * Set the security of the VAP of a running OneWifi again (decision D-6):
 * OneWifi applies it through the HAL and creates the VAP again.
 */
extern te_errno onewifi_ts_dut_set_vap(onewifi_ts_ctx *ctx,
                                       onewifi_ts_vap_mode mode);

extern te_errno onewifi_ts_sta_start(onewifi_ts_ctx *ctx);

/**
 * Send one command to the station and return its reply.
 *
 * @param ctx       Context.
 * @param reply     String to append the reply to, or @c NULL.
 * @param fmt       Command, printf-like.
 */
extern te_errno onewifi_ts_sta_cmd(onewifi_ts_ctx *ctx, te_string *reply,
                                   const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

/** Send a command the station answers with "OK" to. */
extern te_errno onewifi_ts_sta_ok(onewifi_ts_ctx *ctx, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/**
 * Select a network of the station and wait for the result.
 *
 * @param ctx           Context.
 * @param net           ONEWIFI_TS_NET_SAE or ONEWIFI_TS_NET_OPEN.
 * @param timeout_ms    How long to wait for COMPLETED.
 * @param state         Where to put the last wpa_state (64 bytes).
 *
 * @return 0 when the station reached COMPLETED, TE_ETIMEDOUT when not.
 */
extern te_errno onewifi_ts_sta_connect(onewifi_ts_ctx *ctx, int net,
                                       int timeout_ms, char *state);

/** Disconnect the station and disable its networks. */
extern te_errno onewifi_ts_sta_disconnect(onewifi_ts_ctx *ctx);

/**
 * Start hostapd in the station container instead of wpa_supplicant, with
 * @p conf of the sta directory of the build set (ONEWIFI_TS_AP_ROGUE or
 * ONEWIFI_TS_AP_BACKHAUL), an AP with ONEWIFI_TS_BACKHAUL_SSID (decision
 * D-19). onewifi_ts_sta_cmd()
 * and onewifi_ts_sta_ok() then talk to hostapd.
 *
 * @param ctx           Context.
 * @param conf          Configuration file.
 * @param timeout_ms    How long to wait for the AP to be enabled.
 */
extern te_errno onewifi_ts_ap_start(onewifi_ts_ctx *ctx, const char *conf,
                                    int timeout_ms);

/** Configuration of the AP with a passphrase the node does not have. */
#define ONEWIFI_TS_AP_ROGUE     "ap.conf"
/**
 * Configuration of the AP of the backhaul as a controller runs it: the
 * passphrase of EasymeshCfg.json and a Multi-AP backhaul BSS.
 */
#define ONEWIFI_TS_AP_BACKHAUL  "ap-backhaul.conf"

/**
 * Give the Beacon and Probe Response frames of the AP the vendor elements
 * @p hex (any element bytes, none when empty) and update the beacon.
 *
 * hostapd adds the elements to the Probe Response frames it builds, and
 * nl80211 sends those as they are. The beacon goes through the element
 * check of nl80211, which refuses malformed elements: with @p beacon
 * NULL that is an error, otherwise @p beacon tells whether the beacon
 * took them.
 */
extern te_errno onewifi_ts_ap_set_elems(onewifi_ts_ctx *ctx, const char *hex,
                                        bool *beacon);

/**
 * The flags hostapd keeps for the first station of the AP
 * ("[AUTH][ASSOC]..."), empty when the AP has no station.
 */
extern te_errno onewifi_ts_ap_sta_flags(onewifi_ts_ctx *ctx, char *flags,
                                        size_t size);

/** Restart the BSS of the AP: its stations lose the link. */
extern te_errno onewifi_ts_ap_restart(onewifi_ts_ctx *ctx);

/**
 * Give the Beacon and Probe Response frames of the AP @p bytes of vendor
 * elements (onewifi_ts_vendor_elems(), none for 0) and update the beacon.
 */
extern te_errno onewifi_ts_ap_elems(onewifi_ts_ctx *ctx, unsigned int bytes);

/** Send an action frame body to the VAP from the station (MGMT_TX). */
extern te_errno onewifi_ts_sta_action(onewifi_ts_ctx *ctx,
                                      const uint8_t *body, size_t len);

/** Read the lines of one kind; see onewifi_ts_seen. */
extern void onewifi_ts_seen_read(onewifi_ts_proc *proc, onewifi_ts_line line,
                                 int timeout_ms, onewifi_ts_seen *seen);

/** Wait for a line of one kind; false when the time ran out or the
 *  program ended first. */
extern bool onewifi_ts_wait_line(onewifi_ts_proc *proc, onewifi_ts_line line,
                                 int timeout_ms);

/** Whether a program is still running. */
extern bool onewifi_ts_proc_alive(onewifi_ts_proc *proc);

/**
 * Wait up to @p timeout_ms for OneWifi to end, then say how it ended:
 * running or not, the exit status, the sanitizer reports.
 */
extern void onewifi_ts_outcome_get(onewifi_ts_ctx *ctx, int timeout_ms,
                                   onewifi_ts_outcome *out);

/** The first sanitizer report whose top frame is @p func, or NULL. */
extern const onewifi_ts_san *onewifi_ts_outcome_san_in(
                                const onewifi_ts_outcome *out,
                                const char *func);

/** A sanitizer report OneWifi makes at every start (he_bus, F-3). */
extern bool onewifi_ts_san_at_start(const onewifi_ts_san *san);

/**
 * Count the reports of an outcome that are not start-up reports, and give
 * the first of them.
 */
extern unsigned int onewifi_ts_outcome_new_san(const onewifi_ts_outcome *out,
                                               const onewifi_ts_san **first);

/** Log the outcome as an artifact. */
extern void onewifi_ts_outcome_log(const onewifi_ts_outcome *out);

/** Name of the build under test, e.g. "OneWifi.vuln.asan". */
extern const char *onewifi_ts_build_name(const onewifi_ts_ctx *ctx);

/* ---- frames: onewifi_ts_frames.c ---- */

/** Elements an association request carries after those of the station. */
typedef enum onewifi_ts_rsn_case {
    ONEWIFI_TS_RSN_VALID = 0,   /**< a second copy of the station's RSN
                                     element: the control */
    ONEWIFI_TS_RSN_LEN2,        /**< an RSN element with the version only */
    ONEWIFI_TS_RSN_LEN1,        /**< an RSN element of 1 byte */
    ONEWIFI_TS_RSN_LEN0_NEAR,   /**< an RSN element of 0 bytes; the
                                     elements after it give counts that
                                     keep the parser inside the frame */
    ONEWIFI_TS_RSN_LEN0_EDGE,   /**< the same with a pairwise count that
                                     takes the parser just past the end of
                                     the stack object the frame is in */
    ONEWIFI_TS_RSN_LEN0_FAR,    /**< the same with a pairwise count that
                                     takes the parser 172 KB further */
} onewifi_ts_rsn_case;

/** Parse a case name of package.xml, or return -1. */
extern int onewifi_ts_rsn_case_parse(const char *name);

/**
 * Elements for VENDOR_ELEM_ADD 13 (the association request) of a case,
 * as hex.
 *
 * @param rsn_case  Case.
 * @param edge_cnt  Pairwise count of ONEWIFI_TS_RSN_LEN0_EDGE.
 * @param hex       String to append the hex to.
 */
extern void onewifi_ts_rsn_elems(onewifi_ts_rsn_case rsn_case,
                                 unsigned int edge_cnt, te_string *hex);

/** Action frame bodies of the action group. */
typedef enum onewifi_ts_act_case {
    ONEWIFI_TS_ACT_GAS_EMPTY = 0,   /**< GAS Initial Request, no fields */
    ONEWIFI_TS_ACT_GAS_TOKEN,       /**< a dialog token, nothing more */
    ONEWIFI_TS_ACT_GAS_ADV0,        /**< an Advertisement Protocol element
                                         of length 0 */
    ONEWIFI_TS_ACT_GAS_DPP6,        /**< a vendor Advertisement Protocol
                                         element of 6 bytes followed by
                                         bytes that read as the DPP OUI */
    ONEWIFI_TS_ACT_GAS_ANQP,        /**< a valid ANQP request: control */
    ONEWIFI_TS_ACT_GAS_DPP,         /**< a valid DPP configuration
                                         request: control */
} onewifi_ts_act_case;

/** Parse a case name of package.xml, or return -1. */
extern int onewifi_ts_act_case_parse(const char *name);

/** Body of an action frame of a case (category onward). */
extern void onewifi_ts_act_body(onewifi_ts_act_case act_case,
                                te_dbuf *body);

/** Messages of the bus group: a he_bus request with one value. */
typedef enum onewifi_ts_bus_case {
    ONEWIFI_TS_BUS_VALID = 0,   /**< a string of 4 bytes: control */
    ONEWIFI_TS_BUS_OVER1,       /**< the string declares 5 bytes */
    ONEWIFI_TS_BUS_OVER9,       /**< the string declares 13 bytes: within
                                     the 9 bytes upstream miscounts */
    ONEWIFI_TS_BUS_SCALAR,      /**< a uint64 with no value bytes */
    ONEWIFI_TS_BUS_FAR,         /**< the string declares 64 MiB */
    ONEWIFI_TS_BUS_SUB_SHORT,   /**< a subscription to a registered event
                                     whose bytes value declares 8 bytes and
                                     carries none */
} onewifi_ts_bus_case;

/** Component name in the messages of the suite. */
#define ONEWIFI_TS_BUS_COMPONENT "onewifi-ts"

/** Parse a case name of package.xml, or return -1. */
extern int onewifi_ts_bus_case_parse(const char *name);

/** A whole he_bus message of a case, as the bus socket takes it. */
extern void onewifi_ts_bus_msg(onewifi_ts_bus_case bus_case, te_dbuf *msg);

/** The initial message of a broadcast client named component. */
extern void onewifi_ts_bus_init_msg(const char *component, te_dbuf *msg);

/** What the he_bus parser of OneWifi logged about the messages. */
typedef struct onewifi_ts_bus_parse {
    unsigned int lines;         /**< "recv buff data len" lines */
    unsigned int past;          /**< lines that parsed more than the
                                     message held */
    char         past_first[64];/**< the first of them: "parsed,length" */
    unsigned int ours;          /**< lines with the length of our message */
    unsigned int ours_parsed;   /**< bytes parsed of the last of them */
} onewifi_ts_bus_parse;

/**
 * Read the "recv buff data len" lines of OneWifi.
 *
 * @param proc      OneWifi.
 * @param msg_len   Length of the message of the test.
 * @param timeout_ms    Time to wait for the first line.
 * @param res       Result.
 *
 * @return TE_EPROTO when a line has another format (decision D-17).
 */
extern te_errno onewifi_ts_bus_parse_read(onewifi_ts_proc *proc,
                                          unsigned int msg_len,
                                          int timeout_ms,
                                          onewifi_ts_bus_parse *res);

/**
 * Send a message to the unicast he_bus socket of OneWifi as user nobody,
 * from the mount namespace of the DUT (decision D-17).
 */
extern te_errno onewifi_ts_bus_send(onewifi_ts_ctx *ctx, const te_dbuf *msg);

/**
 * Connect to the broadcast he_bus socket of OneWifi as user nobody, send a
 * message and close, as onewifi_ts_bus_send() does (decision D-17).
 */
extern te_errno onewifi_ts_bus_broadcast_send(onewifi_ts_ctx *ctx,
                                              const te_dbuf *msg);

/**
 * Vendor specific elements for the Beacon and Probe Response frames of the
 * AP of the station (vendor_elements of hostapd), as hex: the
 * fewest elements of up to 257 bytes with the OUI 00:50:f2, a type no
 * station knows and zeros, @p bytes in all, rounded down to a whole
 * element of at least 6 bytes.
 */
extern void onewifi_ts_vendor_elems(unsigned int bytes, te_string *hex);

/** Elements of the AP of the sta/scan_ies cases. */
typedef enum onewifi_ts_scan_case {
    ONEWIFI_TS_SCAN_VALID = 0,  /**< one vendor element (control) */
    ONEWIFI_TS_SCAN_TRUNC_SSID, /**< a last SSID element that declares 2
                                     bytes more than the IEs hold */
    ONEWIFI_TS_SCAN_EXT_EMPTY,  /**< an extension element of 0 bytes */
    ONEWIFI_TS_SCAN_EHT_SHORT,  /**< EHT Operation with the extension ID
                                     only */
    ONEWIFI_TS_SCAN_HE_SHORT,   /**< HE Operation of 5 bytes, the least
                                     the parser takes */
    ONEWIFI_TS_SCAN_RSN_COUNT,  /**< an RSN element with a pairwise count
                                     of 65535 and no suites */
    ONEWIFI_TS_SCAN_MANY,       /**< 120 vendor elements of 4 bytes */
} onewifi_ts_scan_case;

extern int onewifi_ts_scan_case_parse(const char *name);
extern void onewifi_ts_scan_elems(onewifi_ts_scan_case scan_case,
                                  te_string *hex);

/** Multi-Link and RNR elements of the sta/backhaul_mlo cases. */
typedef enum onewifi_ts_mlo_case {
    ONEWIFI_TS_MLO_MLE = 0,     /**< a Basic Multi-Link element with the
                                     MLD address and link ID 1 */
    ONEWIFI_TS_MLO_MLE_SHORT,   /**< a Multi-Link element of 12 bytes,
                                     too short for the link ID */
    ONEWIFI_TS_MLO_RNR_SELF,    /**< the element and an RNR that names the
                                     AP itself as link 2 */
    ONEWIFI_TS_MLO_RNR_FAR,     /**< the element and an RNR with a link on
                                     a 6 GHz channel no AP uses */
    ONEWIFI_TS_MLO_RNR_BIG,     /**< the element and an RNR whose TBTT
                                     count and length run past it */
} onewifi_ts_mlo_case;

extern int onewifi_ts_mlo_case_parse(const char *name);

/**
 * Elements of an MLO case as hex.
 *
 * @param mlo_case  Case.
 * @param bssid     BSSID of the AP.
 * @param hex       String to append the hex to.
 */
extern void onewifi_ts_mlo_elems(onewifi_ts_mlo_case mlo_case,
                                 const uint8_t *bssid, te_string *hex);

/* ---- RPCs of agent/rpcs_onewifi: onewifi_ts_rpc.c ---- */

extern te_errno rpc_onewifi_bus_send(rcf_rpc_server *rpcs, int pid,
                                     const char *path, unsigned int uid,
                                     const uint8_t *data, size_t len);

extern te_errno rpc_onewifi_radio_new(rcf_rpc_server *rpcs, const char *name,
                                      int *radio_id, int *wiphy,
                                      uint8_t mac[6]);
extern te_errno rpc_onewifi_radio_del(rcf_rpc_server *rpcs,
                                      const char *name);
extern te_errno rpc_onewifi_radio_give(rcf_rpc_server *rpcs, const char *phy,
                                       int pid, const char *ifname,
                                       const char *bridge);
extern te_errno rpc_onewifi_wpa_request(rcf_rpc_server *rpcs,
                                        const char *ctrl, const char *cmd,
                                        int timeout_ms, te_string *reply);

/** A process on the agent and its UIDs. */
typedef struct onewifi_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    char         name[64];
} onewifi_ts_proc_owner;

extern te_errno rpc_onewifi_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                        onewifi_ts_proc_owner **procs,
                                        size_t *n);

/* ---- host-baseline helpers ---- */

/** One number as a Bublik chart (MI measurement, line graph). */
extern void onewifi_ts_chart(const char *tool, const char *name,
                             const char *title, double value);

/** Fold the findings of src by directory into dst (stable verdicts). */
extern void onewifi_ts_issues_by_dir(const tapi_kernel_issues *src,
                                     tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* !__ONEWIFI_TS_H__ */
