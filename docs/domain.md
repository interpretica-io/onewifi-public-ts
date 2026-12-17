# Domain

## Product

rdkcentral/OneWifi is the Wi-Fi manager of RDK-B gateways and extenders
(Apache-2.0). One process (`OneWifi`) owns the radios through rdk-wifi-hal,
which embeds the hostapd 2.11 library (rdk-wifi-libhostap) and talks
nl80211 to the driver. It keeps the VAP configuration in its database and
takes changes over the bus (he_bus on the BPI platform, rbus on a
gateway) as webconfig documents. The monitor thread parses what stations
send and keeps per-station statistics.

The lab builds the BPI-R4 platform flavour of OneWifi, rdk-wifi-hal and
rdk-wifi-libhostap for x86_64 (D-11) and runs it on mac80211_hwsim radios
(D-3).

## Environment and impact

A gateway in a home or a small office. OneWifi runs as root with every
capability. When it fails, every client of every VAP loses Wi-Fi until
the process restarts. A crash that a station can repeat is a denial of
service for the whole site.

## Actors

| Actor | Trust | Reach |
|---|---|---|
| Station in radio range, not associated | none | probe, authentication, association, public action frames |
| Associated station | knows the PSK or SAE password, or none on an open VAP | data frames, EAPOL, action frames |
| Operator / cloud | trusted | webconfig over the bus, TR-181 |
| Other RDK-B processes | trusted, same host | the bus |

## Interfaces

| Interface | Spec | In scope |
|---|---|---|
| 802.11 management frames (association request IEs) | IEEE 802.11-2020 9.4.2.24 (RSN element) | yes: rsn group |
| 802.11 public action frames (GAS Initial Request) | IEEE 802.11-2020 9.6.7.12, Wi-Fi Easy Connect (DPP) 3.0 | yes: action group |
| Webconfig over the bus | OneWifi webconfig JSON (no public spec) | used to configure the VAP (D-6), not attacked |
| he_bus Unix sockets `/tmp/bus_*_routed` | no spec | start-up only (F-3), local |
| Files `/nvram/*`, `/rdklogs/logs/*` | no spec | deployment group |

## Data

The VAP passphrase (`/nvram/wifi_defaults.txt` on BPI) is secret. Station
MAC addresses and capabilities are personal data kept in memory.

## Lifecycle

Install (files in `/nvram`, `/usr/bin`), first start (default VAPs from
the platform), configuration (webconfig), operation (stations come and
go), restart. The suite covers start, configuration and operation.

## Standards

ETSI EN 303 645 provision 5.6 (minimise exposed attack surfaces) and 5.9
(resilience to outages) give the availability requirements. IEEE 802.11
gives the frame formats. No certification target (D-1).

## Domain pitfalls

Parsers of information elements that trust a length byte. Unsigned length
arithmetic that wraps. Frames accepted before authentication. Iterators
shared between threads.
