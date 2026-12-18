/** @file
 * @brief onewifi-ts: context, DUT, station and outcome
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "ONEWIFI TS"

#include "te_config.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "te_defs.h"
#include "te_str.h"
#include "te_sleep.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test.h"
#include "tapi_mem.h"
#include "tapi_rpc_unistd.h"
#include "tapi_job_factory_rpc.h"
#include "tapi_file.h"
#include "te_mi_log.h"
#include "onewifi_ts.h"

/* Pulling nothing: the image is built in the lab (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* OneWifi brings its VAP up in about 10 s, an ASan build in about 40 s. */
#define VAP_UP_MS           120000
/* The webconfig apply recreates the VAP: a few seconds. */
#define CONF_MS             60000
/* The webconfig bus answers once OneWifi has loaded its configuration. */
#define CONF_TRIES          20
#define POLL_MS             200
#define STA_UP_MS           15000
/* F-4 showed 3 s after the VAP came up with its configuration. */
#define START_SETTLE_MS     5000
#define WPA_REQ_MS          5000

/*
 * Sanitizer settings of OneWifi: go on after a report (the build is in
 * recover mode, decision D-9), no leak report at exit (the container is
 * removed under it).
 */
static const char *san_env =
    "ASAN_OPTIONS=detect_leaks=0:halt_on_error=0:abort_on_error=0:"
    "handle_segv=1:print_cmdline=1";
/* the TSan builds report every race and go on (decision D-18) */
static const char *tsan_env =
    "TSAN_OPTIONS=halt_on_error=0:report_signal_unsafe=0:history_size=4";

/*
 * The lines of OneWifi the tests read (decision D-10). Each pattern with
 * a group extracts its first group.
 */
static const char *ow_re[ONEWIFI_TS_L_NUM] = {
    [ONEWIFI_TS_L_VAP_UP] = "wifi_hal_createVAP:[0-9]+: interface:(wlan0) "
                            "bss enabled:1",
    [ONEWIFI_TS_L_CONF] = "decode_multivap_subdoc:[0-9]+: (decode success)",
    [ONEWIFI_TS_L_SAN] = "(ERROR: AddressSanitizer: [A-Za-z-]+|"
                         "WARNING: ThreadSanitizer: [a-z -]+[a-z]|"
                         "#[0-9]+ 0x[0-9a-f]+ in [A-Za-z_][A-Za-z_0-9:]*|"
                         "#[0-9]+ [A-Za-z_][A-Za-z_0-9:]* |"
                         "Previous [a-z ]+ of size|"
                         "(allocated|freed|created) by|is located in)",
    [ONEWIFI_TS_L_ASSOC] = "device_associated:[0-9]+ (operating standard)",
    [ONEWIFI_TS_L_RSN_CIPHER] = "ie_parse_rsn:[0-9]+ cipher_suite\\[([^]]*)\\]",
    [ONEWIFI_TS_L_RSN_AKM] = "ie_parse_rsn:[0-9]+ key_mgmt\\[([^]]*)\\]",
    [ONEWIFI_TS_L_RSN_CAPS] = "ie_parse_rsn:[0-9]+ rsn_capabilities"
                              "\\[(0x[0-9a-f]+)\\]",
    [ONEWIFI_TS_L_RSN_VER] = "Unkown RSN IE version \\[(-?[0-9]+)\\]",
    [ONEWIFI_TS_L_RSN_SHORT] = "RSN IE is too short \\[([0-9]+)\\] for the "
                               "version",
    [ONEWIFI_TS_L_RSN_REJECT] = "ie_parse_rsn:[0-9]+ (RSN IE is too short "
                                "\\[[0-9]+\\] for key_mgmt|Wrong cipher "
                                "suite count|No key_mgmt|Wrong key_mgmt "
                                "count|No rsn_capabilities)",
    [ONEWIFI_TS_L_ACT_SHORT] = "Dropping short ACTION frame \\(len=([0-9]+)",
    [ONEWIFI_TS_L_PUB_SHORT] = "Dropping short public action frame "
                               "\\(len=([0-9]+)",
    [ONEWIFI_TS_L_GAS_ADV] = "advertisement proto element (id:[0-9]+ "
                             "length:[0-9]+)",
    [ONEWIFI_TS_L_GAS_BAD] = "(Invalid GAS initial request frame[^\\n]*)",
    [ONEWIFI_TS_L_GAS_ANQP] = "anqp gas initial req frame received call "
                              "back, length:([0-9]+)",
    [ONEWIFI_TS_L_GAS_DPP] = "dpp gas initial req frame received callback, "
                             "length:([0-9]+)",
    [ONEWIFI_TS_L_BUS_LEN] = "recv buff data len:([0-9]+, actual "
                             "len:[0-9]+)",
    [ONEWIFI_TS_L_BUS_SHORT] = "Insufficient data: value (type:0x[0-9a-f]+ "
                               "len:[0-9]+, remaining:[0-9]+)",
    [ONEWIFI_TS_L_EXT_SCAN] = "ext_start_scan:[0-9]+ (start Scan) on radio",
    [ONEWIFI_TS_L_EXT_CONNECT] = "ext_try_connecting:[0-9]+ connecting to "
                                 "(ssid:[^ ]+ bssid:[0-9a-f:]+)",
    /* the HAL log of the mesh station mode, after the memset() of the
     * current BSS (rdk-wifi-hal, nl80211_connect_sta()) */
    [ONEWIFI_TS_L_HAL_CONNECT] = "nl80211_connect_sta:[0-9]+: (Enabled "
                                 "multi_ap_backhaul_sta):1",
    [ONEWIFI_TS_L_EXT_STATE] = "change connection state: [a-z_]+ -> "
                               "([a-z_]+)",
    [ONEWIFI_TS_L_EXT_SCAN_AP] = "process_ext_scan_results:[0-9]+: AP with "
                                 "(ssid:.*, bssid:[0-9a-f:]+)",
    [ONEWIFI_TS_L_HAL_MLE] = "needs_mlo_probe: (Found Multi-Link Element)",
    [ONEWIFI_TS_L_HAL_BSS] = "scan_info_handler:[0-9]+: \\[SCAN\\] found "
                             "bss:([0-9a-f:]+ .* ssid:.*) on freq",
    [ONEWIFI_TS_L_HAL_NO_MGMT] = "wifi_drv_set_operstate:[0-9]+: (Failed to "
                                 "register for management frames)",
    [ONEWIFI_TS_L_HAL_AUTH_ERR] = "wifi_supplicant_drv_authenticate:[0-9]+: "
                                  "autheticate command failed: ret=(-?[0-9]+)",
    [ONEWIFI_TS_L_HAL_EAPOL_ERR] = "wpa_sm_eapol_send:[0-9]+: error:(.*)",
};

/* "aa:bb:cc:dd:ee:ff" of an address. */
static const char *
mac_str(const uint8_t *mac, char *buf, size_t size)
{
    te_snprintf(buf, size, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
                mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_ONEWIFI_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
onewifi_ts_ctx_init(onewifi_ts_ctx *ctx, const char *build, const char *san)
{
    te_errno rc;

    memset(ctx, 0, sizeof(*ctx));
    if (!one_of(build, "vuln", "fixed") ||
        !(one_of(san, "asan", "plain") || strcmp(san, "tsan") == 0))
    {
        ERROR("unknown build: '%s' '%s'", build, san);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    ctx->start_retries = 1;
    te_strlcpy(ctx->build, build, sizeof(ctx->build));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    te_strlcpy(ctx->root, env_or("ONEWIFI_TS_BUILD",
                                 "/var/tmp/onewifi-ts-build"),
               sizeof(ctx->root));
    te_strlcpy(ctx->image, env_or("ONEWIFI_TS_IMAGE", "aob-uwm-wifi:24.04"),
               sizeof(ctx->image));
    te_snprintf(ctx->ctrl, sizeof(ctx->ctrl), "%s/wlan0",
                ONEWIFI_TS_CTRL_DIR);

    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->att_ta, "pco_att", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->att);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->iut_factory);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->att, &ctx->att_factory);
    if (rc != 0)
    {
        ERROR("cannot set up the agents: %r", rc);
        return rc;
    }
    RING("onewifi-ts: OneWifi.%s.%s, build set %s, image %s, IUT %s "
         "(DUT radio and container), ATT %s (station radio and container)",
         build, strcmp(san, "plain") == 0 ? "" : san, ctx->root,
         ctx->image, ctx->iut_ta, ctx->att_ta);
    return 0;
}

const char *
onewifi_ts_build_name(const onewifi_ts_ctx *ctx)
{
    static char name[64];

    te_snprintf(name, sizeof(name), "OneWifi.%s%s%s", ctx->build,
                strcmp(ctx->san, "plain") == 0 ? "" : ".",
                strcmp(ctx->san, "plain") == 0 ? "" : ctx->san);
    return name;
}

void
onewifi_ts_path(const onewifi_ts_ctx *ctx, const char *rel, char *buf,
                size_t size)
{
    te_snprintf(buf, size, "%s/%s", ctx->root, rel);
}

static void
proc_stop(onewifi_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

void
onewifi_ts_ctx_fini(onewifi_ts_ctx *ctx)
{
    proc_stop(&ctx->wpas);
    proc_stop(&ctx->ow);
    if (ctx->sta != NULL)
    {
        (void)tapi_container_remove(ctx->sta, CMD_TIMEOUT_MS);
        ctx->sta = NULL;
    }
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
    }
    /* a removed container gives its radio back: delete it */
    if (ctx->sta_radio)
        (void)rpc_onewifi_radio_del(ctx->att, ONEWIFI_TS_PHY_STA);
    if (ctx->ap_radio)
        (void)rpc_onewifi_radio_del(ctx->iut, ONEWIFI_TS_PHY_AP);
    ctx->sta_radio = ctx->ap_radio = false;
    if (ctx->att_factory != NULL)
    {
        tapi_job_factory_destroy(ctx->att_factory);
        ctx->att_factory = NULL;
    }
    if (ctx->iut_factory != NULL)
    {
        tapi_job_factory_destroy(ctx->iut_factory);
        ctx->iut_factory = NULL;
    }
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: a container left by an aborted
 * run (decision D-5). Nothing it prints is parsed.
 */
static te_errno
docker_cli(tapi_job_factory_t *factory, const char **argv, int *exit_code)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t   st;
    te_errno            rc;

    rc = tapi_job_simple_create(factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

static te_errno
remove_stale(tapi_job_factory_t *factory, const char *name)
{
    const char *rm_old[] = { "docker", "rm", "-f", name, NULL };
    int         code = -1;

    return docker_cli(factory, rm_old, &code);
}

te_errno
onewifi_ts_leftovers_remove(onewifi_ts_ctx *ctx)
{
    te_errno rc;

    rc = remove_stale(ctx->iut_factory, ONEWIFI_TS_DUT);
    if (rc == 0)
        rc = remove_stale(ctx->att_factory, ONEWIFI_TS_STA);
    /* the radios of removed containers come back to the agent: delete
     * them; a radio that is not there is not an error */
    if (rc == 0)
        rc = rpc_onewifi_radio_del(ctx->iut, ONEWIFI_TS_PHY_AP);
    if (rc == 0)
        rc = rpc_onewifi_radio_del(ctx->att, ONEWIFI_TS_PHY_STA);
    return rc;
}

/* PID of the first process of a container, for its network namespace. */
static te_errno
container_pid(tapi_container *c, int *pid)
{
    te_string v = TE_STRING_INIT;
    char     *end = NULL;
    long      p;
    te_errno  rc;

    rc = tapi_container_inspect(c, "{{.State.Pid}}", CMD_TIMEOUT_MS, &v);
    if (rc != 0)
        return rc;
    p = strtol(te_string_value(&v), &end, 10);
    if (end == te_string_value(&v) || p <= 0)
    {
        ERROR("container PID is '%s'", te_string_value(&v));
        te_string_free(&v);
        return TE_RC(TE_TAPI, TE_EPROTO);
    }
    te_string_free(&v);
    *pid = (int)p;
    return 0;
}

static te_errno
proc_start(tapi_container *c, onewifi_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(c, argv, argc, &proc->job);
    for (i = 0; rc == 0 && re != NULL && i < ONEWIFI_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s: %r", name, rc);
    return rc;
}

/*
 * /nvram/InterfaceMap.json of the radio of this test. rdk-wifi-hal maps
 * the radio of the map to the wiphy whose nl80211 index is "Index" of the
 * phy, and mac80211_hwsim gives each new radio a new index (decision
 * D-12): the map is written for each test, on the IUT agent, and copied
 * in. One private VAP on wlan0 in brlan0, as on a BPI with one radio.
 */
/*
 * The debug logs of the controller and the monitor: /tmp/wifiCtrl and
 * /tmp/wifiMon, links to the standard output of OneWifi (D-10). /tmp is
 * sticky and the kernel protects links there: root follows one only when
 * root owns it. The IUT agent runs as root and makes them through the
 * root of the container, so they belong to root.
 */
static te_errno
dut_log_links(onewifi_ts_ctx *ctx, int pid)
{
    static const char *names[] = { "wifiCtrl", "wifiMon" };
    char               path[128];
    unsigned int       i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        te_snprintf(path, sizeof(path), "/proc/%d/root/tmp/%s", pid,
                    names[i]);
        RPC_AWAIT_ERROR(ctx->iut);
        if (rpc_symlink(ctx->iut, "/dev/stdout", path) != 0)
        {
            ERROR("cannot link %s to the output of OneWifi", path);
            return RPC_ERRNO(ctx->iut);
        }
    }
    return 0;
}

static te_errno
dut_ifmap(onewifi_ts_ctx *ctx, int wiphy, onewifi_ts_vap_mode mode)
{
    bool     sta = mode == ONEWIFI_TS_VAP_MESH_STA;
    char     path[128];
    te_errno rc;

    te_snprintf(path, sizeof(path), "/tmp/onewifi-ts-ifmap-%d.json", wiphy);
    rc = tapi_file_create_ta(ctx->iut_ta, path,
            "{\"PhyList\":[{\"Index\":%d,\"RadioList\":[{\"Index\":0,"
            "\"RadioName\":\"wlan0\",\"InterfaceList\":[{"
            "\"InterfaceName\":\"wlan0\",\"Bridge\":\"brlan0\","
            "\"vlanId\":0,\"vapIndex\":%d,\"vapName\":\"%s\"}]}]}]}\n",
            wiphy, sta ? ONEWIFI_TS_STA_VAP_INDEX : 0,
            sta ? ONEWIFI_TS_STA_VAP : ONEWIFI_TS_VAP);
    if (rc == 0)
        rc = tapi_container_copy_in(ctx->dut, path,
                                    "/nvram/InterfaceMap.json",
                                    CMD_TIMEOUT_MS);
    (void)tapi_file_ta_unlink_fmt(ctx->iut_ta, "%s", path);
    if (rc != 0)
        ERROR("cannot give the DUT its interface map: %r", rc);
    return rc;
}

/*
 * OneWifi as an EasyMesh node (decision D-19). The BPI build reads the
 * mode from /nvram/EasymeshCfg.json unless /nvram/rdkb_user_easymesh_off
 * is there: without that file, Colocated_mode 0 of the build set makes a
 * node, whose backhaul station scans for the SSID of the same file. The
 * INFO and ERROR lines of rdk-wifi-hal go to /rdklogs/logs/wifiHal.txt,
 * linked to the output of OneWifi as the debug logs are (D-10).
 */
/* the lines of hostapd the tests read (decision D-19) */
static const char *ap_re[ONEWIFI_TS_L_NUM] = {
    [ONEWIFI_TS_L_AP_EVENT] = "(wlan0: (STA|AP-|CTRL-EVENT|WPA:|SAE).*)",
};

/*
 * An EasyMesh node: OneWifi runs as a node, and the HAL writes its
 * statistics log, with each BSS of a scan, to the output of OneWifi.
 */
static te_errno
dut_mesh_node(onewifi_ts_ctx *ctx, int pid)
{
    char path[128];
    int  fd;

    te_snprintf(path, sizeof(path), "/proc/%d/root/tmp/wifiHalStats", pid);
    RPC_AWAIT_ERROR(ctx->iut);
    if (rpc_symlink(ctx->iut, "/dev/stdout", path) != 0)
    {
        ERROR("cannot link %s to the output of OneWifi", path);
        return RPC_ERRNO(ctx->iut);
    }
    te_snprintf(path, sizeof(path), "/proc/%d/root/nvram/wifiHalStatsDbg",
                pid);
    RPC_AWAIT_ERROR(ctx->iut);
    fd = rpc_open(ctx->iut, path, RPC_O_WRONLY | RPC_O_CREAT, 0600);
    if (fd < 0)
    {
        ERROR("cannot create %s", path);
        return RPC_ERRNO(ctx->iut);
    }
    rpc_close(ctx->iut, fd);

    te_snprintf(path, sizeof(path),
                "/proc/%d/root/nvram/rdkb_user_easymesh_off", pid);
    RPC_AWAIT_ERROR(ctx->iut);
    if (rpc_unlink(ctx->iut, path) != 0 &&
        RPC_ERRNO(ctx->iut) != RPC_ENOENT)
    {
        ERROR("cannot remove %s", path);
        return RPC_ERRNO(ctx->iut);
    }
    return 0;
}

static const char *
vap_mode_str(onewifi_ts_vap_mode mode)
{
    return mode == ONEWIFI_TS_VAP_OPEN ? "None" : "WPA3-Personal";
}

/*
 * Set the VAP through the webconfig bus with the configuration client of
 * the suite (decision D-6): the one program the suite runs in the DUT
 * container besides OneWifi. Only its exit status is used.
 */
static te_errno
dut_set_vap(onewifi_ts_ctx *ctx, onewifi_ts_vap_mode mode)
{
    const char *argv[] = { "/owts-bin/ow_vap_security", ONEWIFI_TS_VAP,
                           vap_mode_str(mode), ONEWIFI_TS_SSID };
    te_string   out = TE_STRING_INIT;
    int         code = -1;
    int         i;
    te_errno    rc = 0;

    for (i = 0; i < CONF_TRIES; i++)
    {
        te_string_reset(&out);
        rc = tapi_container_exec(ctx->dut, argv, TE_ARRAY_LEN(argv),
                                 CMD_TIMEOUT_MS, &out, &code);
        if (rc != 0)
            break;
        RING("ow_vap_security: exit %d: %s", code, te_string_value(&out));
        /* 2: the bus does not answer yet */
        if (code != 2)
            break;
        te_motivated_msleep(3000, "let OneWifi serve its configuration");
    }
    te_string_free(&out);
    if (rc != 0)
        return rc;
    if (code != 0)
    {
        ERROR("ow_vap_security exited with %d", code);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    return 0;
}

te_errno
onewifi_ts_dut_set_vap(onewifi_ts_ctx *ctx, onewifi_ts_vap_mode mode)
{
    if (ctx->dut == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);
    return dut_set_vap(ctx, mode);
}

static te_errno
dut_start_once(onewifi_ts_ctx *ctx, onewifi_ts_vap_mode mode)
{
    tapi_container_opt opt = tapi_container_default_opt;
    char               mount[300];
    char               src[300];
    char               prog[64];
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *env[] = { san_env, tsan_env };
    const char        *mounts[] = { mount };
    const char        *extra[] = { "-w", "/tmp" };
    /*
     * TSan of gcc 13 cannot map its shadow memory with the address space
     * randomisation of the lab kernel (6.8, 32 random bits): setarch -R
     * turns it off for OneWifi only (decision D-18).
     */
    const char        *argv_tsan[] = { "setarch", "x86_64", "-R", prog };
    const char        *argv[] = { prog };
    static const struct { const char *from; const char *to; } copy[] = {
        { "rootfs/nvram", "/nvram" },
        { "rootfs/rdklogs", "/rdklogs" },
    };
    unsigned int       i;
    int                radio_id = -1;
    int                wiphy = -1;
    int                pid = 0;
    te_errno           rc;

    rc = remove_stale(ctx->iut_factory, ONEWIFI_TS_DUT);
    if (rc != 0)
        return rc;
    rc = rpc_onewifi_radio_new(ctx->iut, ONEWIFI_TS_PHY_AP, &radio_id,
                               &wiphy, ctx->ap_mac);
    if (rc != 0)
    {
        ERROR("cannot make the radio of the DUT: %r", rc);
        return rc;
    }
    ctx->ap_radio = true;

    te_snprintf(mount, sizeof(mount), "%s/bin:/owts-bin:ro", ctx->root);
    opt.image = ctx->image;
    opt.name = ONEWIFI_TS_DUT;
    opt.network = "none";
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.env = env;
    opt.n_env = TE_ARRAY_LEN(env);
    opt.mounts = mounts;
    opt.n_mounts = TE_ARRAY_LEN(mounts);
    /* OneWifi runs as root with every capability on RDK-B (D-2) */
    opt.privileged = true;
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    rc = tapi_container_run(ctx->iut_factory, &opt, RUN_TIMEOUT_MS,
                            &ctx->dut);
    if (rc != 0)
    {
        ERROR("cannot run the DUT container from %s: %r", ctx->image, rc);
        return rc;
    }

    for (i = 0; i < TE_ARRAY_LEN(copy); i++)
    {
        onewifi_ts_path(ctx, copy[i].from, src, sizeof(src));
        rc = tapi_container_copy_in(ctx->dut, src, copy[i].to,
                                    CMD_TIMEOUT_MS);
        if (rc != 0)
        {
            ERROR("cannot copy %s into the DUT: %r", copy[i].from, rc);
            return rc;
        }
    }
    rc = dut_ifmap(ctx, wiphy, mode);
    if (rc != 0)
        return rc;

    rc = container_pid(ctx->dut, &pid);
    if (rc == 0)
    {
        ctx->dut_pid = pid;
        rc = dut_log_links(ctx, pid);
    }
    if (rc == 0 && mode == ONEWIFI_TS_VAP_MESH_STA)
        rc = dut_mesh_node(ctx, pid);
    if (rc == 0)
        rc = rpc_onewifi_radio_give(ctx->iut, ONEWIFI_TS_PHY_AP, pid,
                                    "wlan0", "brlan0");
    if (rc != 0)
    {
        ERROR("cannot give the radio to the DUT: %r", rc);
        return rc;
    }

    /* the name decides that OneWifi serves the bus: it must contain
     * "OneWifi" (is_server_process(), decision D-6) */
    te_strlcpy(prog, "/owts-bin/", sizeof(prog));
    te_strlcat(prog, onewifi_ts_build_name(ctx), sizeof(prog));
    if (strcmp(ctx->san, "tsan") == 0)
        rc = proc_start(ctx->dut, &ctx->ow, "OneWifi", argv_tsan,
                        TE_ARRAY_LEN(argv_tsan), ow_re);
    else
        rc = proc_start(ctx->dut, &ctx->ow, "OneWifi", argv,
                        TE_ARRAY_LEN(argv), ow_re);
    if (rc != 0)
        return rc;
    if (mode == ONEWIFI_TS_VAP_MESH_STA)
    {
        if (!onewifi_ts_wait_line(&ctx->ow, ONEWIFI_TS_L_EXT_SCAN,
                                  VAP_UP_MS))
        {
            ERROR("the mesh station of OneWifi does not scan");
            return TE_RC(TE_TAPI, TE_ETIMEDOUT);
        }
        RING("DUT up: %s, EasyMesh node, %s scans for %s", prog,
             ONEWIFI_TS_STA_VAP, ONEWIFI_TS_BACKHAUL_SSID);
        return 0;
    }
    if (!onewifi_ts_wait_line(&ctx->ow, ONEWIFI_TS_L_VAP_UP, VAP_UP_MS))
    {
        ERROR("OneWifi did not bring the VAP up");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }

    rc = dut_set_vap(ctx, mode);
    if (rc != 0)
        return rc;
    if (!onewifi_ts_wait_line(&ctx->ow, ONEWIFI_TS_L_CONF, CONF_MS) ||
        !onewifi_ts_wait_line(&ctx->ow, ONEWIFI_TS_L_VAP_UP, CONF_MS))
    {
        ERROR("OneWifi did not apply the VAP configuration");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    RING("DUT up: %s, VAP %s %s, SSID %s, BSSID %s", prog, ONEWIFI_TS_VAP,
         vap_mode_str(mode), ONEWIFI_TS_SSID,
         mac_str(ctx->ap_mac, src, sizeof(src)));
    return 0;
}

/* Stop OneWifi, remove the DUT container and its radio. */
static void
dut_stop(onewifi_ts_ctx *ctx)
{
    proc_stop(&ctx->ow);
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
    }
    if (ctx->ap_radio)
        (void)rpc_onewifi_radio_del(ctx->iut, ONEWIFI_TS_PHY_AP);
    ctx->ap_radio = false;
}

/* The exit status of OneWifi when it ended, or -1 while it runs. */
static int
ow_status(onewifi_ts_ctx *ctx)
{
    tapi_job_status_t st;

    if (ctx->ow.job.job == NULL || tapi_job_is_running(ctx->ow.job.job))
        return -1;
    if (tapi_job_wait(ctx->ow.job.job, 0, &st) != 0 ||
        st.type != TAPI_JOB_STATUS_EXITED)
        return 255;
    return st.value;
}

te_errno
onewifi_ts_dut_start(onewifi_ts_ctx *ctx, onewifi_ts_vap_mode mode)
{
    unsigned int attempt;
    te_errno     rc = 0;

    for (attempt = 0; attempt <= ctx->start_retries; attempt++)
    {
        if (attempt > 0)
        {
            WARN("OneWifi ended with status %d while it started (findings "
                 "F-4): starting it again, attempt %u of %u (decision D-13)",
                 ctx->start_status, attempt + 1, ctx->start_retries + 1);
            dut_stop(ctx);
        }
        rc = dut_start_once(ctx, mode);
        /*
         * F-4 shows within seconds of the configuration: the DUT is up
         * only when OneWifi still runs after that.
         */
        if (rc == 0)
            te_motivated_msleep(START_SETTLE_MS, "let a start-up crash show");
        ctx->start_status = ow_status(ctx);
        if (ctx->start_status < 0)
            return rc;
        rc = TE_RC(TE_TAPI, TE_ECHILD);
    }
    ERROR("OneWifi ended with status %d while it started",
          ctx->start_status);
    return rc;
}

/*
 * Start a program of the station container with its control socket in
 * ONEWIFI_TS_CTRL_DIR: wpa_supplicant, or hostapd for the AP of the
 * attacker (decision D-19). Both speak the same control protocol.
 */
static te_errno
att_start(onewifi_ts_ctx *ctx, const char *what, const char **argv,
          size_t argc)
{
    tapi_container_opt opt = tapi_container_default_opt;
    char               m_sta[300];
    char               m_bin[300];
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *mounts[] = {
        m_sta, m_bin, ONEWIFI_TS_CTRL_DIR ":" ONEWIFI_TS_CTRL_DIR };
    const char        *caps[] = { "NET_ADMIN", "NET_RAW" };
    uint8_t            mac[6];
    char               mac_buf[32];
    int                radio_id = -1;
    int                wiphy = -1;
    int                pid = 0;
    int                waited;
    te_errno           rc;

    RPC_AWAIT_ERROR(ctx->att);
    if (rpc_mkdir(ctx->att, ONEWIFI_TS_CTRL_DIR, RPC_S_IRWXU) != 0 &&
        RPC_ERRNO(ctx->att) != RPC_EEXIST)
    {
        ERROR("cannot make %s on %s", ONEWIFI_TS_CTRL_DIR, ctx->att_ta);
        return TE_RC(TE_TAPI, TE_EFAIL);
    }
    rc = remove_stale(ctx->att_factory, ONEWIFI_TS_STA);
    if (rc != 0)
        return rc;
    rc = rpc_onewifi_radio_new(ctx->att, ONEWIFI_TS_PHY_STA, &radio_id,
                               &wiphy, mac);
    if (rc != 0)
    {
        ERROR("cannot make the radio of the station: %r", rc);
        return rc;
    }
    ctx->sta_radio = true;

    te_snprintf(m_sta, sizeof(m_sta), "%s/sta:/owts-sta:ro", ctx->root);
    te_snprintf(m_bin, sizeof(m_bin), "%s/bin:/owts-bin:ro", ctx->root);
    opt.image = ctx->image;
    opt.name = ONEWIFI_TS_STA;
    opt.network = "none";
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.mounts = mounts;
    opt.n_mounts = TE_ARRAY_LEN(mounts);
    opt.caps_add = caps;
    opt.n_caps_add = TE_ARRAY_LEN(caps);
    rc = tapi_container_run(ctx->att_factory, &opt, RUN_TIMEOUT_MS,
                            &ctx->sta);
    if (rc == 0)
        rc = container_pid(ctx->sta, &pid);
    memcpy(ctx->att_mac, mac, sizeof(ctx->att_mac));
    if (rc == 0)
        rc = rpc_onewifi_radio_give(ctx->att, ONEWIFI_TS_PHY_STA, pid,
                                    "wlan0", "");
    if (rc == 0)
        rc = proc_start(ctx->sta, &ctx->wpas, what, argv, argc,
                        strcmp(what, "hostapd") == 0 ? ap_re : NULL);
    if (rc != 0)
    {
        ERROR("cannot start %s: %r", what, rc);
        return rc;
    }

    for (waited = 0; waited < STA_UP_MS; waited += 500)
    {
        te_string reply = TE_STRING_INIT;

        RPC_AWAIT_ERROR(ctx->att);
        rc = rpc_onewifi_wpa_request(ctx->att, ctx->ctrl, "PING", 1000,
                                     &reply);
        if (rc == 0 && strncmp(te_string_value(&reply), "PONG", 4) == 0)
        {
            te_string_free(&reply);
            RING("%s up: %s on %s", what,
                 mac_str(mac, mac_buf, sizeof(mac_buf)), ctx->ctrl);
            return 0;
        }
        te_string_free(&reply);
        te_msleep(500);
    }
    ERROR("%s does not answer on %s", what, ctx->ctrl);
    return TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

te_errno
onewifi_ts_sta_start(onewifi_ts_ctx *ctx)
{
    const char *argv[] = { "/owts-bin/wpa_supplicant", "-i", "wlan0",
                           "-D", "nl80211", "-c", "/owts-sta/sta.conf",
                           "-d" };
    /* the debug log of the station only when asked: it is large */
    size_t      argc = TE_ARRAY_LEN(argv) -
                       (getenv("ONEWIFI_TS_WPAS_DEBUG") != NULL ? 0 : 1);

    return att_start(ctx, "wpa_supplicant", argv, argc);
}

static te_errno
sta_vcmd(onewifi_ts_ctx *ctx, te_string *reply, const char *fmt, va_list ap)
{
    te_string cmd = TE_STRING_INIT;
    te_string r = TE_STRING_INIT;
    te_errno  rc;

    te_string_append_va(&cmd, fmt, ap);
    rc = rpc_onewifi_wpa_request(ctx->att, ctx->ctrl, te_string_value(&cmd),
                                 WPA_REQ_MS, &r);
    if (rc == 0 && reply != NULL)
        te_string_append(reply, "%s", te_string_value(&r));
    te_string_free(&cmd);
    te_string_free(&r);
    return rc;
}

te_errno
onewifi_ts_sta_cmd(onewifi_ts_ctx *ctx, te_string *reply, const char *fmt,
                   ...)
{
    va_list  ap;
    te_errno rc;

    va_start(ap, fmt);
    rc = sta_vcmd(ctx, reply, fmt, ap);
    va_end(ap);
    return rc;
}

te_errno
onewifi_ts_sta_ok(onewifi_ts_ctx *ctx, const char *fmt, ...)
{
    te_string reply = TE_STRING_INIT;
    va_list   ap;
    te_errno  rc;

    va_start(ap, fmt);
    rc = sta_vcmd(ctx, &reply, fmt, ap);
    va_end(ap);
    if (rc == 0 && strncmp(te_string_value(&reply), "OK", 2) != 0)
    {
        ERROR("wpa_supplicant answered '%s'", te_string_value(&reply));
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    te_string_free(&reply);
    return rc;
}

/*
 * The value of @p key in a STATUS reply: the reply is "key=value" lines,
 * the format of the control interface of wpa_supplicant and hostapd. A
 * reply without the key is an error, never a state (decision D-7).
 */
static te_errno
status_value(const char *reply, const char *key, char *val, size_t size)
{
    const char *p = reply;
    size_t      klen = strlen(key);

    while (p != NULL && *p != '\0')
    {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=')
        {
            p += klen + 1;
            te_snprintf(val, size, "%.*s", (int)strcspn(p, "\n"), p);
            return 0;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    ERROR("STATUS reply without %s: '%s'", key, reply);
    return TE_RC(TE_TAPI, TE_EPROTO);
}

static te_errno
status_state(const char *reply, char *state, size_t size)
{
    return status_value(reply, "wpa_state", state, size);
}

te_errno
onewifi_ts_sta_connect(onewifi_ts_ctx *ctx, int net, int timeout_ms,
                       char *state)
{
    int      waited;
    te_errno rc;

    te_strlcpy(state, "-", 64);
    rc = onewifi_ts_sta_ok(ctx, "SELECT_NETWORK %d", net);
    for (waited = 0; rc == 0 && waited < timeout_ms; waited += 500)
    {
        te_string reply = TE_STRING_INIT;

        rc = onewifi_ts_sta_cmd(ctx, &reply, "STATUS");
        if (rc == 0)
            rc = status_state(te_string_value(&reply), state, 64);
        te_string_free(&reply);
        if (rc == 0 && strcmp(state, "COMPLETED") == 0)
            return 0;
        te_msleep(500);
    }
    if (rc == 0)
    {
        te_string scan = TE_STRING_INIT;

        /* what the station saw, for the reader of a failed connection */
        if (onewifi_ts_sta_cmd(ctx, &scan, "SCAN_RESULTS") == 0)
            TEST_ARTIFACT("station in %s after %d ms; scan results:\n%s",
                          state, timeout_ms, te_string_value(&scan));
        te_string_free(&scan);
    }
    return rc != 0 ? rc : TE_RC(TE_TAPI, TE_ETIMEDOUT);
}

te_errno
onewifi_ts_sta_disconnect(onewifi_ts_ctx *ctx)
{
    te_errno rc = onewifi_ts_sta_ok(ctx, "DISCONNECT");

    if (rc == 0)
        rc = onewifi_ts_sta_ok(ctx, "DISABLE_NETWORK all");
    return rc;
}

te_errno
onewifi_ts_ap_start(onewifi_ts_ctx *ctx, const char *conf, int timeout_ms)
{
    char        path[128];
    const char *argv[] = { "/usr/sbin/hostapd", path };
    char        state[64] = "-";
    int         waited;
    te_errno    rc;

    te_snprintf(path, sizeof(path), "/owts-sta/%s", conf);
    rc = att_start(ctx, "hostapd", argv, TE_ARRAY_LEN(argv));
    for (waited = 0; rc == 0 && waited < timeout_ms; waited += 500)
    {
        te_string reply = TE_STRING_INIT;

        rc = onewifi_ts_sta_cmd(ctx, &reply, "STATUS");
        if (rc == 0)
            rc = status_value(te_string_value(&reply), "state", state,
                              sizeof(state));
        te_string_free(&reply);
        if (rc == 0 && strcmp(state, "ENABLED") == 0)
            return 0;
        te_msleep(500);
    }
    if (rc == 0)
    {
        ERROR("hostapd is in state %s after %d ms", state, timeout_ms);
        rc = TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    return rc;
}

te_errno
onewifi_ts_ap_set_elems(onewifi_ts_ctx *ctx, const char *hex, bool *beacon)
{
    /* an empty value removes the elements */
    te_errno rc = onewifi_ts_sta_ok(ctx, "SET vendor_elements %s", hex);

    if (rc != 0)
        return rc;
    rc = onewifi_ts_sta_ok(ctx, "UPDATE_BEACON");
    if (beacon == NULL)
        return rc;
    *beacon = (rc == 0);
    return TE_RC_GET_ERROR(rc) == TE_EFAIL || rc == 0 ? 0 : rc;
}

te_errno
onewifi_ts_ap_elems(onewifi_ts_ctx *ctx, unsigned int bytes)
{
    te_string hex = TE_STRING_INIT;
    te_errno  rc;

    onewifi_ts_vendor_elems(bytes, &hex);
    rc = onewifi_ts_ap_set_elems(ctx, te_string_value(&hex), NULL);
    te_string_free(&hex);
    return rc;
}

te_errno
onewifi_ts_ap_sta_flags(onewifi_ts_ctx *ctx, char *flags, size_t size)
{
    te_string reply = TE_STRING_INIT;
    te_errno  rc;

    rc = onewifi_ts_sta_cmd(ctx, &reply, "STA-FIRST");
    /* no station: an empty reply, or FAIL in some versions */
    if (rc == 0 && (reply.len == 0 ||
                    strncmp(te_string_value(&reply), "FAIL", 4) == 0))
        te_strlcpy(flags, "", size);
    else if (rc == 0)
        rc = status_value(te_string_value(&reply), "flags", flags, size);
    te_string_free(&reply);
    return rc;
}

te_errno
onewifi_ts_ap_restart(onewifi_ts_ctx *ctx)
{
    te_errno rc = onewifi_ts_sta_ok(ctx, "DISABLE");

    if (rc == 0)
        rc = onewifi_ts_sta_ok(ctx, "ENABLE");
    return rc;
}

te_errno
onewifi_ts_sta_action(onewifi_ts_ctx *ctx, const uint8_t *body, size_t len)
{
    te_string hex = TE_STRING_INIT;
    char      bssid[32];
    size_t    i;
    te_errno  rc;

    for (i = 0; i < len; i++)
        te_string_append(&hex, "%02x", body[i]);
    mac_str(ctx->ap_mac, bssid, sizeof(bssid));
    rc = onewifi_ts_sta_ok(ctx, "MGMT_TX %s %s freq=%d wait_time=200 "
                           "action=%s", bssid, bssid, ONEWIFI_TS_FREQ,
                           te_string_value(&hex));
    te_string_free(&hex);
    return rc;
}

bool
onewifi_ts_proc_alive(onewifi_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

void
onewifi_ts_seen_read(onewifi_ts_proc *proc, onewifi_ts_line line,
                     int timeout_ms, onewifi_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0 && !buf.eos)
        {
            if (seen->n == 0)
                te_strlcpy(seen->first, buf.data.ptr, sizeof(seen->first));
            te_strlcpy(seen->last, buf.data.ptr, sizeof(seen->last));
            te_strlcat(seen->all, buf.data.ptr, sizeof(seen->all));
            te_strlcat(seen->all, ";", sizeof(seen->all));
            seen->n++;
        }
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

bool
onewifi_ts_wait_line(onewifi_ts_proc *proc, onewifi_ts_line line,
                     int timeout_ms)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int               waited;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    for (waited = 0; waited < timeout_ms && !got; waited += POLL_MS)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0 && buf.data.len > 0 && !buf.eos)
            got = true;
        else if (!tapi_job_is_running(proc->job.job))
            break;
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

/* Frames of inline helpers, libc and the sanitizer runtime. */
static bool
frame_skipped(const char *func)
{
    static const char *skip[] = { "WPA_GET_", "WPA_PUT_", "mem", "str",
                                  "__", "malloc", "free", "calloc", "send",
                                  "recv", NULL };
    unsigned int i;

    for (i = 0; skip[i] != NULL; i++)
    {
        if (strncmp(func, skip[i], strlen(skip[i])) == 0)
            return true;
    }
    return false;
}

/*
 * Fold the report lines into reports: "ERROR: ..." opens one, its first
 * stack runs to the first line that is not a frame, and the first frame
 * of that stack that is not a helper is the top.
 */
/* The places a report names, in the order they come (san_parse_line()). */
enum san_state {
    SAN_TOP = 0,        /* the first frame of the access */
    SAN_TOP_FROM,       /* its caller */
    SAN_WAIT_PREV,      /* TSan: the "Previous ..." line */
    SAN_PREV,           /* the first frame of the other access */
    SAN_PREV_FROM,      /* its caller */
    SAN_DONE,
};

/* The function of a frame line: "#0 0x... in func" (ASan), "#0 func " (TSan) */
static bool
san_frame_func(const char *line, char *func, size_t size)
{
    const char *in = strstr(line, " in ");

    if (in != NULL)
        in += strlen(" in ");
    else if ((in = strchr(line, ' ')) != NULL && strncmp(in + 1, "0x", 2) != 0)
        in++;
    else
        return false;
    te_strlcpy(func, in, size);
    func[strcspn(func, " ")] = '\0';
    return func[0] != '\0';
}

static void
san_parse_line(onewifi_ts_outcome *out, const char *line, bool *in_stack)
{
    static const char *hdr[] = { "ERROR: AddressSanitizer: ",
                                 "WARNING: ThreadSanitizer: " };
    onewifi_ts_san    *cur;
    char               func[128];
    unsigned int       i;

    for (i = 0; i < TE_ARRAY_LEN(hdr); i++)
    {
        if (strncmp(line, hdr[i], strlen(hdr[i])) != 0)
            continue;
        out->n_san_all++;
        *in_stack = out->n_san < ONEWIFI_TS_MAX_SAN;
        if (*in_stack)
        {
            cur = &out->san[out->n_san++];
            memset(cur, 0, sizeof(*cur));
            te_strlcpy(cur->kind, line + strlen(hdr[i]), sizeof(cur->kind));
            cur->state = SAN_TOP;
        }
        return;
    }
    if (out->n_san == 0 || !*in_stack)
        return;
    cur = &out->san[out->n_san - 1];
    if (strncmp(line, "Previous ", strlen("Previous ")) == 0)
    {
        if (cur->state <= SAN_WAIT_PREV)
            cur->state = SAN_PREV;
        return;
    }
    if (line[0] != '#')
    {
        /* allocation, free or thread creation stacks: not an access */
        *in_stack = false;
        return;
    }
    if (!san_frame_func(line, func, sizeof(func)) || frame_skipped(func))
        return;
    switch (cur->state)
    {
        case SAN_TOP:
            te_strlcpy(cur->top, func, sizeof(cur->top));
            cur->state = SAN_TOP_FROM;
            break;
        case SAN_TOP_FROM:
            te_strlcpy(cur->top_from, func, sizeof(cur->top_from));
            cur->state = SAN_WAIT_PREV;
            break;
        case SAN_PREV:
            te_strlcpy(cur->prev, func, sizeof(cur->prev));
            cur->state = SAN_PREV_FROM;
            break;
        case SAN_PREV_FROM:
            te_strlcpy(cur->prev_from, func, sizeof(cur->prev_from));
            cur->state = SAN_DONE;
            break;
        default:
            return;
    }
    if (cur->state != SAN_DONE)
        return;
    /* TSan reports one race again for each pair of stacks: keep one per
     * pair of places */
    for (i = 0; i + 1 < out->n_san; i++)
    {
        if (strcmp(out->san[i].kind, cur->kind) == 0 &&
            strcmp(out->san[i].top, cur->top) == 0 &&
            strcmp(out->san[i].top_from, cur->top_from) == 0 &&
            strcmp(out->san[i].prev, cur->prev) == 0 &&
            strcmp(out->san[i].prev_from, cur->prev_from) == 0)
        {
            out->n_san--;
            *in_stack = false;
            break;
        }
    }
}

void
onewifi_ts_outcome_get(onewifi_ts_ctx *ctx, int timeout_ms,
                       onewifi_ts_outcome *out)
{
    tapi_job_status_t st;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    bool              in_stack = false;

    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    if (ctx->ow.job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(ctx->ow.job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(ctx->ow.job.job);
    if (!out->running && tapi_job_wait(ctx->ow.job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    while (ctx->ow.line[ONEWIFI_TS_L_SAN] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(
                                ctx->ow.line[ONEWIFI_TS_L_SAN]),
                            500, &buf) == 0)
    {
        if (buf.data.len > 0 && !buf.eos)
            san_parse_line(out, buf.data.ptr, &in_stack);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
}

const onewifi_ts_san *
onewifi_ts_outcome_san_in(const onewifi_ts_outcome *out, const char *func)
{
    unsigned int i;

    for (i = 0; i < out->n_san; i++)
    {
        if (strcmp(out->san[i].top, func) == 0)
            return &out->san[i];
    }
    return NULL;
}

/*
 * The reports OneWifi makes at every start, with no input from outside:
 * the he_bus code sizes the buffer of a bool without room for it
 * (findings-intake F-3). They are known and are not the subject of the
 * tests that send frames.
 */
bool
onewifi_ts_san_at_start(const onewifi_ts_san *san)
{
    return strcmp(san->top, "convert_he_bus_raw_data_to_buffer") == 0 ||
           strcmp(san->top, "ipc_unix_send_data_and_wait_for_res") == 0;
}

unsigned int
onewifi_ts_outcome_new_san(const onewifi_ts_outcome *out,
                           const onewifi_ts_san **first)
{
    unsigned int i;
    unsigned int n = 0;

    *first = NULL;
    for (i = 0; i < out->n_san; i++)
    {
        if (onewifi_ts_san_at_start(&out->san[i]))
            continue;
        if (n++ == 0)
            *first = &out->san[i];
    }
    return n;
}

void
onewifi_ts_outcome_log(const onewifi_ts_outcome *out)
{
    te_string    s = TE_STRING_INIT;
    unsigned int i;

    te_string_append(&s, "OneWifi %s", out->running ? "running" : "ended");
    if (!out->running)
        te_string_append(&s, ", exit status %d", out->exit_code);
    if (out->n_san_all > 0)
        te_string_append(&s, "\n%u sanitizer reports, %u places",
                         out->n_san_all, out->n_san);
    for (i = 0; i < out->n_san; i++)
    {
        te_string_append(&s, "\n%s in %s", out->san[i].kind,
                         out->san[i].top[0] != '\0' ? out->san[i].top : "?");
        if (out->san[i].top_from[0] != '\0')
            te_string_append(&s, " from %s", out->san[i].top_from);
        if (out->san[i].prev[0] != '\0')
            te_string_append(&s, ", against %s from %s", out->san[i].prev,
                             out->san[i].prev_from);
    }
    TEST_ARTIFACT("%s", te_string_value(&s));
    te_string_free(&s);
}

void
onewifi_ts_chart(const char *tool, const char *name, const char *title,
                 double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
onewifi_ts_issues_by_dir(const tapi_kernel_issues *src,
                         tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}

/* The unicast he_bus socket of OneWifi, and user nobody. */
#define BUS_SOCKET  "/tmp/bus_unicast_routed"
#define BUS_BROADCAST_SOCKET "/tmp/bus_broadcast_routed"
#define BUS_UID     65534

te_errno
onewifi_ts_bus_send(onewifi_ts_ctx *ctx, const te_dbuf *msg)
{
    if (ctx->dut_pid <= 0)
        return TE_RC(TE_TAPI, TE_ENOENT);
    return rpc_onewifi_bus_send(ctx->iut, ctx->dut_pid, BUS_SOCKET, BUS_UID,
                                msg->ptr, msg->len);
}

te_errno
onewifi_ts_bus_broadcast_send(onewifi_ts_ctx *ctx, const te_dbuf *msg)
{
    if (ctx->dut_pid <= 0)
        return TE_RC(TE_TAPI, TE_ENOENT);
    return rpc_onewifi_bus_send(ctx->iut, ctx->dut_pid, BUS_BROADCAST_SOCKET,
                                BUS_UID, msg->ptr, msg->len);
}

/*
 * The one parser of the he_bus summary line (decision D-17): "<parsed>,
 * actual len:<length>", the group of ONEWIFI_TS_L_BUS_LEN. Any other
 * format is an error, not an empty result.
 */
te_errno
onewifi_ts_bus_parse_read(onewifi_ts_proc *proc, unsigned int msg_len,
                          int timeout_ms, onewifi_ts_bus_parse *res)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    te_errno          rc = 0;
    unsigned int      parsed;
    unsigned int      len;
    char              tail;

    memset(res, 0, sizeof(*res));
    if (proc->job.job == NULL || proc->line[ONEWIFI_TS_L_BUS_LEN] == NULL)
        return TE_RC(TE_TAPI, TE_ENOENT);
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(
                                proc->line[ONEWIFI_TS_L_BUS_LEN]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0 && !buf.eos)
        {
            if (sscanf(buf.data.ptr, "%u, actual len:%u%c", &parsed, &len,
                       &tail) != 2)
            {
                ERROR("he_bus summary line of an unknown format: '%s'",
                      buf.data.ptr);
                rc = TE_RC(TE_TAPI, TE_EPROTO);
            }
            else
            {
                res->lines++;
                if (parsed > len)
                {
                    if (res->past == 0)
                        te_snprintf(res->past_first,
                                    sizeof(res->past_first), "%u,%u",
                                    parsed, len);
                    res->past++;
                }
                if (len == msg_len)
                {
                    res->ours++;
                    res->ours_parsed = parsed;
                }
            }
        }
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
    return rc;
}
