/*
 * onewifi-ts lab tool: set the security mode of one VAP the way the DML
 * of RDK-B does. It reads the configuration of OneWifi from
 * Device.WiFi.WebConfig.Data.Init_dml, sets Security.Mode of the named
 * VAP and its SSID, and sends it back as a "Vap_2.4G" webconfig subdoc to
 * Device.WiFi.WebConfig.Data.Subdoc.South. It talks to the he_bus of the
 * OneWifi it runs next to, so it runs in the DUT container.
 *
 * Usage: ow_vap_security <vap name> <mode> <ssid>
 *        mode: None, WPA2-Personal, WPA3-Personal, ... (decode_security_object)
 * Exit status: 0 the subdoc was taken, 1 usage, 2 bus, 3 configuration.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cjson/cJSON.h>
#include "he_bus_core.h"

#define INIT_DML "Device.WiFi.WebConfig.Data.Init_dml"
#define SOUTH    "Device.WiFi.WebConfig.Data.Subdoc.South"

int main(int argc, char **argv)
{
    he_bus_handle_t h = NULL;
    he_bus_raw_data_t d;
    cJSON *cfg, *vaps, *vap, *doc, *arr, *sec;
    char *text, *json;
    int i;

    if (argc != 4) {
        fprintf(stderr, "usage: %s <vap name> <security mode> <ssid>\n", argv[0]);
        return 1;
    }
    if (he_bus_open(&h, "onewifi_ts_vap_security") != he_bus_error_success) {
        fprintf(stderr, "he_bus_open failed\n");
        return 2;
    }
    memset(&d, 0, sizeof(d));
    if (he_bus_get_data(h, INIT_DML, &d) != he_bus_error_success ||
        d.raw_data.bytes == NULL || d.raw_data_len == 0) {
        fprintf(stderr, "cannot get %s\n", INIT_DML);
        return 2;
    }
    text = calloc(1, d.raw_data_len + 1);
    if (text == NULL)
        return 3;
    memcpy(text, d.raw_data.bytes, d.raw_data_len);
    cfg = cJSON_Parse(text);
    vaps = cJSON_GetObjectItem(cfg, "WifiVapConfig");
    if (!cJSON_IsArray(vaps)) {
        fprintf(stderr, "no WifiVapConfig in %s\n", INIT_DML);
        return 3;
    }
    vap = NULL;
    for (i = 0; i < cJSON_GetArraySize(vaps); i++) {
        cJSON *v = cJSON_GetArrayItem(vaps, i);
        const char *n = cJSON_GetStringValue(cJSON_GetObjectItem(v, "VapName"));
        if (n != NULL && strcmp(n, argv[1]) == 0)
            vap = v;
    }
    sec = vap != NULL ? cJSON_GetObjectItem(vap, "Security") : NULL;
    if (sec == NULL) {
        fprintf(stderr, "no VAP %s with a Security object\n", argv[1]);
        return 3;
    }
    cJSON_ReplaceItemInObject(vap, "SSID", cJSON_CreateString(argv[3]));
    cJSON_ReplaceItemInObject(sec, "Mode", cJSON_CreateString(argv[2]));
    if (strcmp(argv[2], "None") == 0)
        cJSON_ReplaceItemInObject(sec, "MFPConfig", cJSON_CreateString("Disabled"));

    doc = cJSON_CreateObject();
    arr = cJSON_CreateArray();
    cJSON_AddStringToObject(doc, "Version", "1.0");
    cJSON_AddStringToObject(doc, "SubDocName", "Vap_2.4G");
    cJSON_DetachItemViaPointer(vaps, vap);
    cJSON_AddItemToArray(arr, vap);
    cJSON_AddItemToObject(doc, "WifiVapConfig", arr);
    json = cJSON_PrintUnformatted(doc);

    memset(&d, 0, sizeof(d));
    d.data_type = he_bus_data_type_string;
    d.raw_data.bytes = json;
    d.raw_data_len = strlen(json) + 1;
    i = he_bus_set_data(h, SOUTH, &d) == he_bus_error_success ? 0 : 2;
    if (i == 0)
        printf("%s: Security.Mode %s, SSID %s sent\n", argv[1], argv[2], argv[3]);
    else
        fprintf(stderr, "cannot set %s\n", SOUTH);
    cJSON_free(json);
    cJSON_Delete(doc);
    cJSON_Delete(cfg);
    free(text);
    he_bus_close(h);
    return i;
}
