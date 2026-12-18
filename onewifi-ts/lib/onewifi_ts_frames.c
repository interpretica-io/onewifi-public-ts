/** @file
 * @brief onewifi-ts: the elements and frames the tests send
 *
 * Every byte here was checked in the lab against the parsers of OneWifi
 * (docs/decisions.md D-12, D-13): the comments say which byte the
 * parser reads as what.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_LGR_USER "ONEWIFI TS"

#include "te_config.h"
#include <string.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_dbuf.h"
#include "onewifi_ts.h"

/*
 * The RSN element of the station (SAE-EXT-KEY, GCMP-256, PMF required).
 * Each case ends with it: hostapd keeps the last RSN element of the
 * request, so the association goes on with the right one and only the
 * monitor of OneWifi, which parses every RSN element, reads the bad one.
 */
static const char rsn_valid[] =
    "301a" "0100" "000fac04" "0100" "000fac09" "0100" "000fac18" "cc00"
    "0000" "000fac06";

/*
 * Supported Rates. The bad cases hold a Supported Rates element of 0
 * bytes ("0100") as the version of the short RSN element; a full one
 * after it keeps the rates hostapd uses valid.
 */
static const char rates[] = "010802040b160c121824";

/*
 * The elements after an RSN element of 0 bytes. ie_parse_rsn() of the
 * upstream code computes left = 0 - 2, a huge size_t, and goes on into
 * the elements that follow:
 *
 *   01 00          version 1 (a Supported Rates element of 0 bytes)
 *   c8 08 00 0f    group suite (the header of an element 0xc8 of 8 bytes
 *                  and its first 2 bytes)
 *   <cnt>          pairwise count, little endian
 *   00 0f ac 04    the first pairwise suite: CCMP
 *
 * then the parser skips the other cnt - 1 suites without reading them
 * and reads the AKM count 4 * cnt bytes later. The element 0xc8 is
 * unknown to hostapd and ignored.
 */
static void
rsn_len0(te_string *hex, unsigned int cnt)
{
    te_string_append(hex, "3000" "0100" "c808000f" "%02x%02x" "000fac04",
                     cnt & 0xff, (cnt >> 8) & 0xff);
}

int
onewifi_ts_rsn_case_parse(const char *name)
{
    static const char *names[] = {
        [ONEWIFI_TS_RSN_VALID] = "valid",
        [ONEWIFI_TS_RSN_LEN2] = "len2",
        [ONEWIFI_TS_RSN_LEN1] = "len1",
        [ONEWIFI_TS_RSN_LEN0_NEAR] = "len0_near",
        [ONEWIFI_TS_RSN_LEN0_EDGE] = "len0_edge",
        [ONEWIFI_TS_RSN_LEN0_FAR] = "len0_far",
    };
    unsigned int i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return i;
    }
    return -1;
}

void
onewifi_ts_rsn_elems(onewifi_ts_rsn_case rsn_case, unsigned int edge_cnt,
                     te_string *hex)
{
    switch (rsn_case)
    {
        case ONEWIFI_TS_RSN_VALID:
            break;

        case ONEWIFI_TS_RSN_LEN2:
            /* version 1 only: both builds stop at the group suite */
            te_string_append(hex, "30020100");
            break;

        case ONEWIFI_TS_RSN_LEN1:
            /*
             * 1 byte: upstream reads the version from it and from the
             * first byte of the next element header (05 01: 261) and
             * stops at "Unkown RSN IE version [261]"
             */
            te_string_append(hex, "300105" "0100");
            break;

        case ONEWIFI_TS_RSN_LEN0_NEAR:
            /*
             * one pairwise suite; then
             *   01 00          AKM count 1 (a Supported Rates element)
             *   c8 04 00 0f    AKM suite 00:0f:c8 type 4: not a known AKM
             *   ac 18          capabilities 0x18ac
             * so upstream logs key_mgmt[] and rsn_capabilities[0x18ac],
             * all of it read outside an element of 0 bytes
             */
            rsn_len0(hex, 1);
            te_string_append(hex, "0100" "c804000fac18");
            break;

        case ONEWIFI_TS_RSN_LEN0_EDGE:
            rsn_len0(hex, edge_cnt);
            break;

        case ONEWIFI_TS_RSN_LEN0_FAR:
            /*
             * 43000 suites: the AKM count is read 172 KB past the frame,
             * outside the stack of the thread
             */
            rsn_len0(hex, 43000);
            break;
    }
    te_string_append(hex, "%s%s", rsn_valid, rates);
}

int
onewifi_ts_act_case_parse(const char *name)
{
    static const char *names[] = {
        [ONEWIFI_TS_ACT_GAS_EMPTY] = "gas_empty",
        [ONEWIFI_TS_ACT_GAS_TOKEN] = "gas_token",
        [ONEWIFI_TS_ACT_GAS_ADV0] = "gas_adv0",
        [ONEWIFI_TS_ACT_GAS_DPP6] = "gas_dpp6",
        [ONEWIFI_TS_ACT_GAS_ANQP] = "gas_anqp",
        [ONEWIFI_TS_ACT_GAS_DPP] = "gas_dpp",
    };
    unsigned int i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return i;
    }
    return -1;
}

/* category Public (4), action GAS Initial Request (10) */
static const uint8_t gas_hdr[] = { 0x04, 0x0a };
/* dialog token, Advertisement Protocol element (108) */
static const uint8_t dpp_tuple[] = {
    0x00,               /* query response info */
    0xdd,               /* advertisement protocol: vendor specific */
    0x05,               /* tuple length */
    0x50, 0x6f, 0x9a,   /* Wi-Fi Alliance OUI */
};

void
onewifi_ts_act_body(onewifi_ts_act_case act_case, te_dbuf *body)
{
    static const uint8_t zero[512] = { 0 };
    uint8_t              b[16];

    te_dbuf_append(body, gas_hdr, sizeof(gas_hdr));
    switch (act_case)
    {
        case ONEWIFI_TS_ACT_GAS_EMPTY:
            /* nothing after the action field */
            break;

        case ONEWIFI_TS_ACT_GAS_TOKEN:
            b[0] = 0x01;
            te_dbuf_append(body, b, 1);
            break;

        case ONEWIFI_TS_ACT_GAS_ADV0:
            /*
             * an element of 0 bytes, Query Request Length 0 and one more
             * byte: upstream reads the protocol ID from the second byte
             * of the length (0: ANQP)
             */
            memcpy(b, (uint8_t[]){ 0x01, 0x6c, 0x00, 0x00, 0x00, 0x00 }, 6);
            te_dbuf_append(body, b, 6);
            break;

        case ONEWIFI_TS_ACT_GAS_DPP6:
            /*
             * a vendor element of 6 bytes, which ends at the OUI; upstream
             * reads the OUI type and the protocol from the Query Request
             * Length, 1a 01: the DPP values, and a length of 282
             */
            b[0] = 0x01;
            b[1] = 0x6c;
            b[2] = sizeof(dpp_tuple);
            te_dbuf_append(body, b, 3);
            te_dbuf_append(body, dpp_tuple, sizeof(dpp_tuple));
            memcpy(b, (uint8_t[]){ 0x1a, 0x01 }, 2);
            te_dbuf_append(body, b, 2);
            te_dbuf_append(body, zero, 282);
            break;

        case ONEWIFI_TS_ACT_GAS_ANQP:
            /* ANQP, a Query List of two IDs (258, 263) */
            memcpy(b, (uint8_t[]){ 0x01, 0x6c, 0x02, 0x00, 0x00, 0x08, 0x00,
                                   0x00, 0x01, 0x04, 0x00, 0x02, 0x01, 0x07,
                                   0x01 }, 15);
            te_dbuf_append(body, b, 15);
            break;

        case ONEWIFI_TS_ACT_GAS_DPP:
            /* a full DPP tuple, then a query of 10 bytes */
            b[0] = 0x01;
            b[1] = 0x6c;
            b[2] = sizeof(dpp_tuple) + 2;
            te_dbuf_append(body, b, 3);
            te_dbuf_append(body, dpp_tuple, sizeof(dpp_tuple));
            memcpy(b, (uint8_t[]){ 0x1a, 0x01, 0x0a, 0x00 }, 4);
            te_dbuf_append(body, b, 4);
            te_dbuf_append(body, zero, 10);
            break;
    }
}

/* ---- he_bus messages of the bus group ---- */

int
onewifi_ts_bus_case_parse(const char *name)
{
    static const char *names[] = {
        [ONEWIFI_TS_BUS_VALID] = "valid",
        [ONEWIFI_TS_BUS_OVER1] = "over1",
        [ONEWIFI_TS_BUS_OVER9] = "over9",
        [ONEWIFI_TS_BUS_SCALAR] = "scalar",
        [ONEWIFI_TS_BUS_FAR] = "far",
        [ONEWIFI_TS_BUS_SUB_SHORT] = "sub_short",
    };
    unsigned int i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return i;
    }
    return -1;
}

/* he_bus_common.h of OneWifi: the values the messages carry */
#define HE_BUS_MSG_IDENTIFICATION_NUM   0x12345678
#define HE_BUS_MSG_SET                  3       /* he_bus_msg_set */
#define HE_BUS_MSG_SET_EVENT            3       /* he_bus_msg_set_event */
#define HE_BUS_TYPE_UINT64              0x50a   /* he_bus_data_type_uint64 */
#define HE_BUS_MSG_SUB_EVENT            7       /* he_bus_msg_sub_event */
#define HE_BUS_TYPE_STRING              0x50e   /* he_bus_data_type_string */
#define HE_BUS_TYPE_BYTES               0x50f   /* he_bus_data_type_bytes */
#define BUS_ELEMENT                     "Device.WiFi.OneWifiTs.Probe"
/* an event OneWifi registers (wifi_ctrl_rbus_handlers.c), so a
 * subscription to it reaches process_bus_sub_event() */
#define BUS_EVENT                       "Device.WiFi.WiFiAPI.result"
#define BUS_SUB_LEN                     8       /* sub_payload_data_t */
#define BUS_FAR_LEN                     (64u << 20)

/* he_bus writes its integers in host order: the lab is x86_64 */
static void
le32(te_dbuf *d, uint32_t v)
{
    uint8_t b[4] = { v, v >> 8, v >> 16, v >> 24 };

    te_dbuf_append(d, b, sizeof(b));
}

static void
cstr(te_dbuf *d, const char *s)
{
    le32(d, strlen(s) + 1);
    te_dbuf_append(d, s, strlen(s) + 1);
}

void
onewifi_ts_bus_msg(onewifi_ts_bus_case bus_case, te_dbuf *msg)
{
    static const char value[] = "abc";  /* 4 bytes with the NUL */
    uint32_t          type = HE_BUS_TYPE_STRING;
    uint32_t          declared = sizeof(value);
    size_t            value_len = sizeof(value);
    uint8_t           set = 1;
    const char       *element = BUS_ELEMENT;
    uint32_t          sub_type = HE_BUS_MSG_SET_EVENT;
    size_t            total_at;
    uint32_t          total;

    switch (bus_case)
    {
        case ONEWIFI_TS_BUS_VALID:
            break;
        case ONEWIFI_TS_BUS_OVER1:
            declared = sizeof(value) + 1;
            break;
        case ONEWIFI_TS_BUS_OVER9:
            declared = sizeof(value) + 9;
            break;
        case ONEWIFI_TS_BUS_SCALAR:
            type = HE_BUS_TYPE_UINT64;
            declared = 0;
            value_len = 0;
            break;
        case ONEWIFI_TS_BUS_FAR:
            declared = BUS_FAR_LEN;
            break;
        case ONEWIFI_TS_BUS_SUB_SHORT:
            element = BUS_EVENT;
            sub_type = HE_BUS_MSG_SUB_EVENT;
            type = HE_BUS_TYPE_BYTES;
            declared = BUS_SUB_LEN;
            value_len = 0;
            break;
    }

    /* convert_bus_raw_msg_data_to_buffer() of he_bus: the header */
    le32(msg, HE_BUS_MSG_IDENTIFICATION_NUM);
    total_at = msg->len;
    le32(msg, 0);
    cstr(msg, ONEWIFI_TS_BUS_COMPONENT);
    le32(msg, HE_BUS_MSG_SET);
    le32(msg, 1);                       /* num_of_obj */
    /* convert_he_bus_data_object_to_buffer(): one object */
    cstr(msg, element);
    le32(msg, sub_type);
    te_dbuf_append(msg, &set, 1);       /* is_data_set */
    le32(msg, 0);                       /* status */
    /* convert_he_bus_raw_data_to_buffer(): the value */
    le32(msg, type);
    le32(msg, declared);
    te_dbuf_append(msg, value, value_len);

    total = msg->len;
    memcpy(msg->ptr + total_at,
           (uint8_t[]){ total, total >> 8, total >> 16, total >> 24 }, 4);
}

#define HE_BUS_MSG_INITAL               1       /* he_bus_inital_msg */

void
onewifi_ts_bus_init_msg(const char *component, te_dbuf *msg)
{
    size_t   total_at;
    uint32_t total;

    /* the first message of a broadcast client: its component name */
    le32(msg, HE_BUS_MSG_IDENTIFICATION_NUM);
    total_at = msg->len;
    le32(msg, 0);
    cstr(msg, component);
    le32(msg, HE_BUS_MSG_INITAL);
    le32(msg, 0);                       /* num_of_obj */
    total = msg->len;
    memcpy(msg->ptr + total_at,
           (uint8_t[]){ total, total >> 8, total >> 16, total >> 24 }, 4);
}


void
onewifi_ts_vendor_elems(unsigned int bytes, te_string *hex)
{
    unsigned int left = bytes;
    unsigned int body;
    unsigned int type = 0x10;
    unsigned int i;

    while (left >= 6)
    {
        body = MIN(left - 2, 255);
        te_string_append(hex, "dd%02x0050f2%02x", body, type++);
        for (i = 4; i < body; i++)
            te_string_append(hex, "00");
        left -= body + 2;
    }
}

int
onewifi_ts_scan_case_parse(const char *name)
{
    static const char *names[] = {
        [ONEWIFI_TS_SCAN_VALID] = "valid",
        [ONEWIFI_TS_SCAN_TRUNC_SSID] = "trunc_ssid",
        [ONEWIFI_TS_SCAN_EXT_EMPTY] = "ext_empty",
        [ONEWIFI_TS_SCAN_EHT_SHORT] = "eht_short",
        [ONEWIFI_TS_SCAN_HE_SHORT] = "he_short",
        [ONEWIFI_TS_SCAN_RSN_COUNT] = "rsn_count",
        [ONEWIFI_TS_SCAN_MANY] = "many",
    };
    unsigned int i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return i;
    }
    return -1;
}

/*
 * The cases of sta/scan_ies, against parse_ies() of rdk-wifi-hal and the
 * parsers of its table (element ID 0 SSID, 48 RSN, 255 extension with
 * HE Operation 36 and EHT Operation 106).
 */
void
onewifi_ts_scan_elems(onewifi_ts_scan_case scan_case, te_string *hex)
{
    unsigned int i;

    switch (scan_case)
    {
        case ONEWIFI_TS_SCAN_VALID:
            te_string_append(hex, "dd050050f21000");
            break;

        case ONEWIFI_TS_SCAN_TRUNC_SSID:
            /*
             * The last element: SSID of 15 bytes with the 13 of the
             * backhaul SSID. parse_ies() takes an element while the bytes
             * left are not fewer than its length field, without the 2
             * bytes of its header.
             */
            te_string_append(hex, "000f");
            for (i = 0; i < strlen(ONEWIFI_TS_BACKHAUL_SSID); i++)
                te_string_append(hex, "%02x",
                                 (uint8_t)ONEWIFI_TS_BACKHAUL_SSID[i]);
            break;

        case ONEWIFI_TS_SCAN_EXT_EMPTY:
            te_string_append(hex, "ff00");
            break;

        case ONEWIFI_TS_SCAN_EHT_SHORT:
            te_string_append(hex, "ff016a");
            break;

        case ONEWIFI_TS_SCAN_HE_SHORT:
            te_string_append(hex, "ff052400400000");
            break;

        case ONEWIFI_TS_SCAN_RSN_COUNT:
            /* version 1, group CCMP, pairwise count 65535, no suites */
            te_string_append(hex, "300a0100000fac04ffff0000");
            break;

        case ONEWIFI_TS_SCAN_MANY:
            for (i = 0; i < 120; i++)
                te_string_append(hex, "dd040050f2%02x", 0x20 + (i & 0x3f));
            break;
    }
}

int
onewifi_ts_mlo_case_parse(const char *name)
{
    static const char *names[] = {
        [ONEWIFI_TS_MLO_MLE] = "mle",
        [ONEWIFI_TS_MLO_MLE_SHORT] = "mle_short",
        [ONEWIFI_TS_MLO_RNR_SELF] = "rnr_self",
        [ONEWIFI_TS_MLO_RNR_FAR] = "rnr_far",
        [ONEWIFI_TS_MLO_RNR_BIG] = "rnr_big",
    };
    unsigned int i;

    for (i = 0; i < TE_ARRAY_LEN(names); i++)
    {
        if (strcmp(name, names[i]) == 0)
            return i;
    }
    return -1;
}

/* MLD address of the Multi-Link element of the cases */
#define MLO_MLD_ADDR "020000aa0001"

/*
 * One Neighbor AP Information field of an RNR with a TBTT Information
 * field of 16 bytes: TBTT offset, BSSID, short SSID, BSS parameters,
 * 20 MHz PSD and the MLD parameters (MLD ID, link ID, change count).
 */
static void
rnr_nap(te_string *hex, uint8_t op_class, uint8_t channel,
        const uint8_t *bssid, uint8_t link_id)
{
    te_string_append(hex, "0010%02x%02x" "00"
                     "%02x%02x%02x%02x%02x%02x" "00000000" "00" "00"
                     "00%02x00", op_class, channel, bssid[0], bssid[1],
                     bssid[2], bssid[3], bssid[4], bssid[5], link_id);
}

/*
 * The cases of sta/backhaul_mlo, against needs_mlo_probe() and
 * extract_mlo_link_info() of rdk-wifi-hal: element 255 with the
 * Multi-Link extension ID 107, and the Reduced Neighbor Report 201.
 */
void
onewifi_ts_mlo_elems(onewifi_ts_mlo_case mlo_case, const uint8_t *bssid,
                     te_string *hex)
{
    static const uint8_t far_bssid[] = { 0x02, 0x00, 0x00, 0xaa, 0x00, 0x02 };

    if (mlo_case == ONEWIFI_TS_MLO_MLE_SHORT)
    {
        /* 12 bytes: the HAL needs 13 for the link ID */
        te_string_append(hex, "ff0c6b1000" "08" MLO_MLD_ADDR "0100");
        return;
    }
    /*
     * Basic Multi-Link element: control with Link ID Info Present,
     * common info of 8 bytes (length, MLD address, link ID 1), 2 bytes
     * of padding to the 13 the HAL takes.
     */
    te_string_append(hex, "ff0d6b1000" "08" MLO_MLD_ADDR "01" "0000");

    switch (mlo_case)
    {
        case ONEWIFI_TS_MLO_RNR_SELF:
            /* operating class 81, channel 6: the channel of the AP */
            te_string_append(hex, "c914");
            rnr_nap(hex, 81, 6, bssid, 2);
            break;

        case ONEWIFI_TS_MLO_RNR_FAR:
            /* operating class 131, channel 37: 6135 MHz */
            te_string_append(hex, "c914");
            rnr_nap(hex, 131, 37, far_bssid, 3);
            break;

        case ONEWIFI_TS_MLO_RNR_BIG:
            /*
             * TBTT count 16 in the low nibble the HAL reads and a TBTT
             * length of 255, in an element of 20 bytes.
             */
            te_string_append(hex, "c914" "0fff5106");
            te_string_append(hex, "00%02x%02x%02x%02x%02x%02x"
                             "000000000000000000", bssid[0], bssid[1],
                             bssid[2], bssid[3], bssid[4], bssid[5]);
            break;

        default:
            break;
    }
}
