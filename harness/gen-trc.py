#!/usr/bin/env python3
# Copyright (C) 2026 Interpretica Unipessoal Lda
# SPDX-License-Identifier: Apache-2.0
"""Write conf/trc.xml from the package.xml files and the expected results
below. Infrastructure: run it after a package.xml or an expectation
changes, then run scripts/check-ts-xml.py."""
import itertools, os, sys
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = os.path.join(TOP, 'onewifi-ts')
GROUPS = ['host-baseline', 'deployment', 'rsn', 'action', 'bus', 'race',
          'sta']

# F-3: OneWifi itself, at every start, through he_bus (findings-intake).
HE_BUS = ('AddressSanitizer at start: heap-buffer-overflow in '
          'convert_he_bus_raw_data_to_buffer; heap-buffer-overflow in '
          'ipc_unix_send_data_and_wait_for_res')

# F-4: OneWifi crashes in hash_map_get_next while it starts, in about one
# start of seven; dut_up starts it once (decision D-13).
START_RACE = {'plain': 'OneWifi ended with status 139 while it started',
              'asan': 'OneWifi ended with status 1 while it started'}

# F-1: upstream ie_parse_rsn on an RSN element shorter than its version.
RSN = {
    'len1': {None: 'ie_parse_rsn read the RSN version past an element of '
                   '1 byte'},
    'len0_near': {None: 'ie_parse_rsn read the AKM and the capabilities '
                        'past an element of 0 bytes'},
    'len0_edge': {'asan': 'AddressSanitizer stack-buffer-overflow in '
                          'ie_parse_rsn on an RSN element of len0_edge',
                  'plain': 'ie_parse_rsn parsed an RSN element shorter than '
                           'the version'},
    # Measured: in the ASan build the reads of len0_far stay in mapped
    # memory that ASan does not poison, so there is no report and no crash.
    'len0_far': {'asan': 'ie_parse_rsn parsed an RSN element shorter than '
                         'the version',
                 'plain': 'OneWifi ended with status 139 on an RSN element '
                          'of len0_far'},
}

# F-2: upstream get_gas_init_frame_evt_params.
GAS = {
    'gas_empty': {'asan': 'AddressSanitizer heap-buffer-overflow in '
                          'get_gas_init_frame_evt_params on a GAS request '
                          'of gas_empty',
                  'plain': 'get_gas_init_frame_evt_params read the '
                           'advertisement element past a GAS request of 0 '
                           'bytes'},
    'gas_token': {'asan': 'AddressSanitizer heap-buffer-overflow in '
                          'get_gas_init_frame_evt_params on a GAS request '
                          'of gas_token',
                  'plain': 'get_gas_init_frame_evt_params read the '
                           'advertisement element past a GAS request of 1 '
                           'bytes'},
    'gas_adv0': {None: 'an ANQP request was accepted with an advertisement '
                       'element of 0 bytes'},
    'gas_dpp6': {None: 'a DPP request was accepted from bytes past an '
                       'advertisement element of 6 bytes'},
}


# F-5: upstream convert_buffer_to_raw_data on a value longer than the
# message that carries it.
BUS = {
    c: {'asan': 'AddressSanitizer heap-buffer-overflow in '
                'convert_buffer_to_raw_data on a bus message of ' + c,
        'plain': 'he_bus parsed a value past the end of a bus message of ' + c}
    for c in ('over1', 'over9', 'scalar', 'sub_short')
}
BUS['far'] = {'asan': 'AddressSanitizer heap-buffer-overflow in '
                      'convert_buffer_to_raw_data on a bus message of far',
              'plain': 'OneWifi ended with status 139 on a bus message of far'}


# F-4 when it shows in an iteration of race/vap_cycles (upstream only).
RACE = {'plain': ['OneWifi ended with status 139 while the VAP was set '
                  'again'],
        'asan': ['AddressSanitizer SEGV in hash_map_get_next while the VAP '
                 'was set again'],
        'tsan': ['ThreadSanitizer data race between two walks of one hash '
                 'map while the VAP was set again']}


# H-1: upstream nl80211_connect_sta of rdk-wifi-hal when the IEs of the
# backhaul AP grow between two connects. H-8: json_parse_string at the
# start of every node.
STA_GROW = ('AddressSanitizer heap-buffer-overflow in nl80211_connect_sta '
            'when the elements of the backhaul AP go from 0 to %s bytes')
# H-3: parse_ies() of the upstream HAL takes a last element that runs 2
# bytes past the elements; the byte past them lands in the SSID.
SCAN_PAST = 'The HAL took bytes past the elements of a BSS into its SSID'
# D-20: on the mac80211 radios of the lab the kernel answers the SAE
# authentication request of the HAL with ENOENT.
JOIN = ('The kernel refused the SAE authentication of the HAL with the AP '
        'of the backhaul (error -2)')
NODE = {'asan': 'AddressSanitizer stack-buffer-overflow in json_parse_string '
                'from json_parse_backhaul_keypassphrase when a node reads '
                'its default passphrase'}


def pick(table, case, san):
    v = table.get(case)
    if v is None:
        return []
    return [v.get(san, v.get(None))]


def expect(group, test, a):
    """Verdicts of one iteration, or [] for PASSED."""
    if group == 'host-baseline':
        return {
            'account_integrity': ['fs.owner: /usr/bin'],
            'fs_perm': ['fs.owner: /usr/bin; fs.setgid: /usr/sbin; '
                        'fs.setuid: /usr/bin; fs.setuid: /usr/sbin'],
        }.get(test, [])
    if group == 'deployment' and test == 'dut_up':
        if a['san'] == 'asan' and a['build'] == 'vuln':
            return Alt(False, [HE_BUS, START_RACE['asan']])
        return Alt(True, [START_RACE[a['san']]])
    if group == 'sta' and test == 'backhaul_connect':
        return {'join': [JOIN]}.get(a['flow'], [])
    if group == 'sta' and test == 'scan_ies_upstream':
        return [SCAN_PAST]
    if group == 'sta' and test in ('scan_ies', 'backhaul_mlo'):
        return []
    if a.get('build') != 'vuln':
        return []
    if group == 'rsn':
        return pick(RSN, a['rsn_case_name'], a['san'])
    if group == 'action':
        return pick(GAS, a['act_case_name'], a['san'])
    if group == 'bus':
        return pick(BUS, a['bus_case_name'], a['san'])
    if group == 'sta' and test in ('backhaul_ies', 'backhaul_ies_size'):
        if a['ies'] == 'grow' and a['san'] == 'asan':
            return [STA_GROW % a['bytes']]
        return []
    if group == 'sta' and test == 'node_start':
        return [NODE[a['san']]] if a['san'] in NODE else []
    if group == 'race' and test == 'bus_clients':
        return ['ThreadSanitizer data race on the broadcast client map of '
                'he_bus']
    if group == 'race':
        if a['san'] == 'tsan':
            return Alt(False, RACE['tsan'])
        return Alt(True, RACE[a['san']])
    return []


class Alt:
    """Results of an iteration whose outcome depends on a race."""

    def __init__(self, passed, verdicts):
        self.passed = passed
        self.verdicts = verdicts


def runs(group):
    root = ET.parse(os.path.join(SUITE, group, 'package.xml')).getroot()
    for run in root.iter('run'):
        script = run.find('script')
        if script is None:
            continue
        name = run.get('name') or script.get('name')
        obj = script.findtext('objective', '').split(' @par')[0].strip()
        obj = obj.rstrip('.')
        args = [(a.get('name'), [v.text for v in a.findall('value')])
                for a in run.findall('arg')]
        yield name, obj, args


def iter_xml(group, test, names, vals, ind):
    a = dict(zip(names, vals))
    v = expect(group, test, a)
    argx = ''.join('<arg name="%s">%s</arg>' % (n, escape(x))
                   for n, x in zip(names, vals))
    if isinstance(v, Alt):
        # A race: each verdict is one expected result, and PASSED is one
        # too when the race may not show in the iteration.
        rx = '<result value="PASSED" />' if v.passed else ''
        rx += ''.join('<result value="FAILED"><verdict>%s</verdict></result>'
                      % escape(x) for x in v.verdicts)
        return ('%s<iter result="%s">%s<notes /><results>%s</results>'
                '</iter>\n' % (ind, 'PASSED' if v.passed else 'FAILED',
                               argx, rx))
    if not v:
        return '%s<iter result="PASSED">%s<notes /></iter>\n' % (ind, argx)
    vx = ''.join('<verdict>%s</verdict>' % escape(x) for x in v)
    return ('%s<iter result="FAILED">%s<notes /><results><result '
            'value="FAILED">%s</result></results></iter>\n'
            % (ind, argx, vx))


def main():
    o = ['<?xml version="1.0" encoding="UTF-8"?>\n<trc_db>\n'
         '  <test name="onewifi-ts" type="package">\n'
         '    <objective>rdkcentral/OneWifi: frames of stations in radio '
         'range</objective>\n    <notes />\n'
         '    <iter result="PASSED">\n      <notes />\n'
         '      <test name="prologue" type="script">\n'
         '        <objective>Check the agent topology, Docker and '
         'mac80211_hwsim</objective>\n        <notes />\n'
         '        <iter result="PASSED"><notes /></iter>\n      </test>\n'
         '      <test name="epilogue" type="script">\n'
         '        <objective>Remove the containers and radios a killed test '
         'left</objective>\n'
         '        <notes />\n        <iter result="PASSED"><notes /></iter>\n'
         '      </test>\n']
    for g in GROUPS:
        o.append('      <test name="%s" type="package">\n        <objective>'
                 '%s</objective>\n        <notes />\n        <iter '
                 'result="PASSED">\n          <notes />\n' % (g, g))
        for name, obj, args in runs(g):
            o.append('          <test name="%s" type="script">\n'
                     '            <objective>%s</objective>\n'
                     '            <notes />\n' % (name, escape(obj)))
            names = [n for n, _ in args]
            for vals in itertools.product(*[v for _, v in args]):
                o.append(iter_xml(g, name, names, vals, ' ' * 12))
            o.append('          </test>\n')
        o.append('        </iter>\n      </test>\n')
    o.append('    </iter>\n  </test>\n</trc_db>\n')
    open(os.path.join(TOP, 'conf', 'trc.xml'), 'w').write(''.join(o))


if __name__ == '__main__':
    sys.exit(main())
