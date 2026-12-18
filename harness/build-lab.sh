#!/bin/bash
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
#
# Build set of onewifi-ts (decision D-11). Infrastructure, not test logic:
# it runs once on the host of the IUT agent before the suite, and the
# deployment/install_manifest test checks what it left.
#
# Usage: build-lab.sh <up-src> <fixed-src> <out>
#
#   <up-src>     a directory with OneWifi (rdkcentral/OneWifi develop
#                f456b39), rdk-wifi-hal, rdk-wifi-libhostap, halinterface
#                and trower-base64 next to each other, as
#                OneWifi/build/linux/bpi/setup.sh leaves them, and the
#                headers of rdkcentral/unified-wifi-mesh (b2a3420) in
#                unified-wifi-mesh/inc: the BPI makefile builds the
#                EasyMesh translator of OneWifi with them
#   <fixed-src>  the same tree with the fix branches of
#                interpretica-io/OneWifi merged: aob/rsn-ie-short,
#                aob/public-action-len, aob/he-bus-lengths,
#                aob/hash-map-itr, aob/he-bus-map
#   <out>        the build set, ONEWIFI_TS_BUILD of the run
#
# Everything is built in the image ONEWIFI_TS_IMAGE (default
# aob-uwm-wifi:24.04: Ubuntu 24.04 with the OneWifi build dependencies,
# hostapd and iw), with the BPI makefile of OneWifi, as its README builds
# the Linux target. The ASan builds add the sanitizer to CC and CXX, so the
# objects and the link both get it, in recover mode (decision D-9): the
# he_bus client of the Linux build writes one byte past a buffer at every
# start, and a run with halt_on_error=0 goes on past that report to the
# code under test.
set -e
[ $# -eq 3 ] || { sed -n '6,21p' "$0"; exit 2; }
UP=$(realpath "$1"); FIX=$(realpath "$2"); OUT=$(realpath -m "$3")
HERE=$(dirname "$(realpath "$0")")
IMAGE=${ONEWIFI_TS_IMAGE:-aob-uwm-wifi:24.04}
# the tools and the station are built as the user who runs this script,
# so the build set is theirs
ME="$(id -u):$(id -g)"
SAN="-fsanitize=address -fsanitize-recover=address -fno-omit-frame-pointer"
TSAN="-fsanitize=thread -fno-omit-frame-pointer"
rm -rf "$OUT/rootfs"
mkdir -p "$OUT/bin" "$OUT/rootfs/nvram" "$OUT/sta" "$OUT/work"

build_ow() {    # <tree-root> <asan|tsan|plain> <dest>
    local root=$1 cc=gcc cxx=g++ werror=
    [ "$2" = asan ] && cc="gcc $SAN" && cxx="g++ $SAN"
    # gcc 13 with -fsanitize=thread warns of a missing return at the end of
    # pick_akm_suite() of the HAL, an if chain that returns in every
    # branch, and the -Werror gate of the HAL (build/linux/makefile.common)
    # stops the build: the TSan build keeps the warnings of the HAL only
    [ "$2" = tsan ] && cc="gcc $TSAN" && cxx="g++ $TSAN" &&
        werror="RDK_HAL_WERROR='-Wall -Wextra'"
    # objects are built in place, next to the sources of all five trees
    docker run --rm -v "$root:/p" "$IMAGE" bash -c "
        find /p -name '*.o' -delete && rm -rf /p/OneWifi/install &&
        mkdir -p /p/OneWifi/install/bin /p/OneWifi/install/lib &&
        cd /p/OneWifi &&
        make -f build/linux/bpi/makefile -j8 CC='$cc' CXX='$cxx' $werror all" \
        > "$OUT/work/build-$(basename "$3").log" 2>&1 ||
        { tail -30 "$OUT/work/build-$(basename "$3").log"; exit 1; }
    cp "$root/OneWifi/install/bin/OneWifi" "$3"
}

# The TSan builds show a data race whether or not its timing ends in a
# crash (findings F-4, decision D-18).
build_ow "$UP"  tsan  "$OUT/bin/OneWifi.vuln.tsan"
build_ow "$FIX" tsan  "$OUT/bin/OneWifi.fixed.tsan"
build_ow "$UP"  asan  "$OUT/bin/OneWifi.vuln.asan"
build_ow "$FIX" asan  "$OUT/bin/OneWifi.fixed.asan"
build_ow "$FIX" plain "$OUT/bin/OneWifi.fixed"
build_ow "$UP"  plain "$OUT/bin/OneWifi.vuln"

# The configuration client of the suite (decision D-6): it links the
# he_bus library of the plain upstream build, the bus OneWifi serves.
cp "$HERE/tools/ow_vap_security.c" "$OUT/work/"
docker run --rm -u "$ME" -v "$UP:/p:ro" -v "$OUT:/o" "$IMAGE" bash -c "
    O=/p/OneWifi && gcc -Wall -Werror -O2 -o /o/bin/ow_vap_security \
        /o/work/ow_vap_security.c -I\$O/source/platform/linux/he_bus/inc \
        -I\$O/source/utils -I\$O/include -I\$O/source/platform/common \
        \$O/install/lib/libhebus.a \$O/source/utils/collection.c \
        -lcjson -lpthread"

# The station of the peer and attacker roles: wpa_supplicant 2.11 of the
# RDK hostap tree, with the control interface and the testing commands
# (VENDOR_ELEM_ADD, MGMT_TX) the tests drive (decision D-7).
rm -rf "$OUT/work/hostap"
cp -r "$UP/rdk-wifi-libhostap/source/hostap-2.11" "$OUT/work/hostap"
cp "$HERE/wpas.config" "$OUT/work/hostap/wpa_supplicant/.config"
docker run --rm -u "$ME" -v "$OUT:/o" "$IMAGE" bash -c "
    cd /o/work/hostap/wpa_supplicant && make clean >/dev/null &&
    make -j8 wpa_supplicant" > "$OUT/work/build-wpas.log" 2>&1 ||
    { tail -30 "$OUT/work/build-wpas.log"; exit 1; }
cp "$OUT/work/hostap/wpa_supplicant/wpa_supplicant" "$OUT/bin/"

# /nvram of the DUT: one private VAP on the one radio of the DUT, gateway
# mode (no EasyMesh agent), the debug logs of the two modules the tests
# read (WIFI_CTRL, WIFI_MON), and a lab passphrase made here, so no secret
# is in the suite.
PASS="owts-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
# InterfaceMap.json names the wiphy index of the radio of each test: the
# suite writes it per test (decision D-12).
cp "$HERE/nvram/EasymeshCfg.json" "$OUT/rootfs/nvram/"
: > "$OUT/rootfs/nvram/rdkb_user_easymesh_off"
: > "$OUT/rootfs/nvram/wifiCtrlDbg"
: > "$OUT/rootfs/nvram/wifiMonDbg"
printf 'bpi_wifi_password=%s\n' "$PASS" > "$OUT/rootfs/nvram/wifi_defaults.txt"
# OneWifi opens its log file for each line it writes: /tmp/<module> with
# the debug flag above, /rdklogs/logs/<module>.txt without. Each of the
# files the tests read is a link to the standard output of the process
# that opens it, so the lines reach the job of OneWifi (decision D-10).
# The links in /tmp come from the suite at the start of the DUT: /tmp is
# sticky, and root follows a link there only when root owns it.
mkdir -p "$OUT/rootfs/rdklogs/logs"
for f in rdklogs/logs/wifiHal.txt rdklogs/logs/wifiWebConfig.txt \
         rdklogs/logs/bus_core_log.txt; do
    ln -sfn /dev/stdout "$OUT/rootfs/$f"
done
# the station knows the same passphrase (network 0) and the open network
# (network 1); both are disabled until a test selects one
sed "s/@PASS@/$PASS/" "$HERE/sta.conf.in" > "$OUT/sta/sta.conf"
# the AP of the attacker and the AP of the backhaul for the sta group
# (decision D-19)
cp "$HERE/ap.conf.in" "$OUT/sta/ap.conf"
cp "$HERE/ap-backhaul.conf.in" "$OUT/sta/ap-backhaul.conf"
chmod 600 "$OUT/rootfs/nvram/wifi_defaults.txt" "$OUT/sta/sta.conf" \
    "$OUT/sta/ap.conf" "$OUT/sta/ap-backhaul.conf"

rm -rf "$OUT/work/hostap"
chmod -R go-w "$OUT"
chmod 755 "$OUT"/bin/*
ls -l "$OUT/bin" "$OUT/rootfs/nvram" "$OUT/sta"
