"""Offline fake API/Indexer/files plus real JSON, HTTP and JS parsing; no live requests."""
import ast
import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_server_inventory import fixture, page, WirePeer, wire, m as server
from test_broker_tls_compact import FakeHost, m as compact, ORIGINAL, CANDIDATE, DER
from test_human_baseline import FakeIndexer, EXPECTED, PRESERVED, search, m as baseline

ROOT = Path(__file__).resolve().parents[2]
RBAC = ROOT / 'siem/rbac'


def module(name):
    spec = importlib.util.spec_from_file_location(name, RBAC / (name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


m = module('human_readonly_operator')
b = module('build_human_readonly_packet')
staging = module('stage_human_readonly')
inventory = module('collect_dashboard_inventory')
ROLES = {name: json.loads((RBAC / file).read_text(encoding='utf-8'))
         for name, file in m.ROLE_FILES.items()}
UI = (b'server.host: 0.0.0.0\nopensearch_security.multitenancy.enabled: false\n'
      b'opensearch_security.readonly_mode.roles: ["kibana_read_only"]\n')
OPERATOR = 'SERVER-OPERATOR-SECRET'


def graph():
    """The reviewed lab shape: two administrator rules, an unused readonly role."""
    catalog, me, processed, config = fixture()
    catalog['roles'][0]['rules'] = [1, 2]
    catalog['rules'] = [
        {'id': 1, 'name': 'existing_elastic_admin', 'roles': [7],
         'rule': {'FIND': {'username': 'elastic'}}},
        {'id': 2, 'name': 'existing_opensearch_admin', 'roles': [7],
         'rule': {'FIND': {'user_name': 'admin'}}}]
    return {'catalog': catalog, 'me': me, 'processed': processed, 'config': config}


def digest(snapshot):
    value = server.summarize(snapshot['catalog'], snapshot['me'], snapshot['processed'],
                             snapshot['config'], OPERATOR)
    value['two_pass_observation_equal'] = True
    return server.digest(value)


class Host(FakeHost):
    """A running Dashboard with the reviewed TLS patch and read-only list."""
    def __init__(self):
        super().__init__()
        self.files[m.UI] = UI
        self.down = ()
        compact.prepare(self)
        compact.install(self)
        compact.resume(self)
        self.events.clear()

    def run(self, argv):
        assert argv[:2] == ['/usr/bin/systemctl', 'show'] and argv[3:] == [
            '--property=ActiveState', '--value'], argv
        return b'inactive\n' if argv[2] in self.down else b'active\n'


class FakeAPI:
    username = OPERATOR
    route = staticmethod(m.API.route)

    def __init__(self):
        self.value, self.calls = graph(), []
        self.lost = self.refused = self.ignored = None
        self.client = SimpleNamespace()

    def snapshot(self):
        return copy.deepcopy(self.value)

    def add(self, **changes):
        rule = {**copy.deepcopy(m.PAYLOAD), 'id': 105, 'roles': [], **changes}
        self.value['catalog']['rules'].append(rule)
        for role in self.value['catalog']['roles']:
            if role['id'] in rule['roles']:
                role['rules'].append(rule['id'])

    def mutate(self, action, role_id, rule_id):
        self.calls.append(self.route(action, role_id, rule_id)[:2])
        self.client.wrote = True
        if action == self.refused:
            raise m.HumanError('WRITE_HTTP_429')
        if action != self.ignored:
            catalog = self.value['catalog']
            role = next(r for r in catalog['roles'] if r['id'] == role_id)
            if action == 'create':
                self.add()
            elif action == 'link':
                role['rules'].append(rule_id)
                catalog['rules'][-1]['roles'] = [role_id]
            elif action == 'unlink':
                role['rules'].remove(rule_id)
                catalog['rules'][-1]['roles'] = []
            else:
                catalog['rules'] = [r for r in catalog['rules'] if r['id'] != rule_id]
        if action == self.lost:
            raise TimeoutError('SECRET-RAW-ERROR')


class ServerRuleTests(unittest.TestCase):
    def setUp(self):
        for key, raw in (('ORIGINAL_SHA', ORIGINAL), ('CANDIDATE_SHA', CANDIDATE), ('CERT_SHA', DER)):
            p = patch.object(compact, key, compact.sha(raw))
            p.start()
            self.addCleanup(p.stop)

    def ready(self):
        host, api = Host(), FakeAPI()
        return host, api, m.ServerRule(
            host, compact, server, inventory, api, expected=digest(graph()))

    def refuses(self, code, action):
        with self.assertRaises((m.HumanError, compact.CompactError, server.InventoryError)) as caught:
            action()
        self.assertEqual(str(caught.exception), code)

    def test_install_adds_only_the_linked_rule_and_rollback_returns_the_exact_graph(self):
        host, api, e = self.ready()
        files = dict(host.files)
        e.preflight()
        self.assertEqual(api.calls, [])
        e.install()
        e.check()
        expected = graph()
        expected['catalog']['rules'].append({**m.PAYLOAD, 'id': 105, 'roles': [8]})
        expected['catalog']['roles'][1]['rules'] = [105]
        self.assertEqual(api.value, expected)
        e.rollback()
        self.assertEqual(api.value, graph())
        self.assertEqual(api.calls, [
            ('POST', '/security/rules'), ('POST', '/security/roles/8/rules?rule_ids=105'),
            ('DELETE', '/security/roles/8/rules?rule_ids=105'), ('DELETE', '/security/rules?rule_ids=105')])
        # No file, service or inhibitor is touched, so there is nothing to restore.
        self.assertEqual((host.files, host.events, host.active), (files, [], 'active'))

    def test_repeating_an_action_writes_nothing_more(self):
        host, api, e = self.ready()
        e.install(); e.install()
        self.assertEqual(len(api.calls), 2)
        e.rollback(); e.rollback()
        self.assertEqual(len(api.calls), 4)
        self.assertEqual(api.value, graph())

    def test_lost_response_is_named_and_the_same_action_then_completes(self):
        for action, run, undo in (('create', 'install', 'rollback'), ('link', 'install', 'rollback'),
                                  ('unlink', 'rollback', 'install'), ('delete', 'rollback', 'install')):
            with self.subTest(action=action):
                host, api, e = self.ready()
                if run == 'rollback':
                    e.install()
                api.lost = action
                self.refuses(action.upper() + '_UNCONFIRMED', getattr(e, run))
                api.lost = None
                getattr(e, run)()
                self.assertEqual(len(api.calls), 4 if run == 'rollback' else 2)
                self.assertEqual(e.state()[1] is None, run == 'rollback')

    def test_refused_write_is_named_with_its_status_and_leaves_a_recoverable_state(self):
        for action, run in (('create', 'install'), ('link', 'install'),
                            ('unlink', 'rollback'), ('delete', 'rollback')):
            with self.subTest(action=action):
                host, api, e = self.ready()
                if run == 'rollback':
                    e.install()
                api.refused = action
                self.refuses(action.upper() + '_WRITE_HTTP_429', getattr(e, run))
                api.refused = None
                getattr(e, run)()

    def test_accepted_response_without_the_real_change_is_not_success(self):
        for action, run in (('create', 'install'), ('link', 'install'),
                            ('unlink', 'rollback'), ('delete', 'rollback')):
            with self.subTest(action=action):
                host, api, e = self.ready()
                if run == 'rollback':
                    e.install()
                api.ignored = action
                self.refuses(action.upper() + '_READBACK', getattr(e, run))

    def test_any_other_difference_refuses_every_action_without_a_write(self):
        def role(api, key, value, index=0):
            api.value['catalog']['roles'][index][key].append(value)

        def rules(api, ids):
            api.value['catalog']['roles'][1]['rules'] = ids

        def user(api):
            api.value['catalog']['users'].append(
                {'id': 9, 'username': 'extra', 'roles': [], 'allow_run_as': False})

        changes = {
            'admin rule': (lambda a: a.value['catalog']['rules'][0].update(rule=m.PREDICATE), 'BASELINE_CHANGED'),
            'extra rule': (lambda a: a.add(id=106, name='other'), 'BASELINE_CHANGED'),
            'extra user': (user, 'BASELINE_CHANGED'),
            'other readonly link': (lambda a: (a.add(roles=[8]), a.add(id=106, name='other', roles=[8])),
                                    'BASELINE_CHANGED'),
            'broker': (lambda a: a.value['catalog']['users'][1].update(id=5), 'RELATIONSHIP'),
            'predicate': (lambda a: a.add(rule={'FIND': {'user_name': 'socanalyst'}}), 'RULE_COLLISION'),
            'reserved id': (lambda a: a.add(id=99), 'RULE_COLLISION'),
            'boolean id': (lambda a: a.add(id=True), 'RULE_COLLISION'),
            'admin link': (lambda a: a.add(roles=[7]), 'RULE_COLLISION'),
            'both links': (lambda a: a.add(roles=[8, 7]), 'RULE_COLLISION'),
            'same name twice': (lambda a: (a.add(), a.add(id=106)), 'RULE_COLLISION'),
            'stale link': (lambda a: (a.add(), role(a, 'rules', 105, 1)), 'LINK_MISMATCH'),
            'missing back link': (lambda a: (a.add(roles=[8]), rules(a, [])), 'LINK_MISMATCH'),
            # Refused before our own link is set aside, so rollback cannot act on them either.
            'link twice in the role': (lambda a: (a.add(roles=[8]), rules(a, [105, 105])), 'DUPLICATE_ID'),
            'link twice in the rule': (lambda a: a.add(roles=[8, 8]), 'DUPLICATE_ID'),
            'text id in the role': (lambda a: (a.add(roles=[8]), rules(a, ['105'])), 'ID_LIST'),
            'extra odd id in the role': (lambda a: (a.add(roles=[8]), rules(a, [105, True])), 'ID_LIST'),
            'text id in the rule': (lambda a: a.add(roles=['8']), 'ID_LIST'),
            'no list in the role': (lambda a: (a.add(), rules(a, None)), 'ID_LIST'),
            'hidden admin link': (lambda a: (a.add(), role(a, 'rules', 105)), 'RELATIONSHIP'),
        }
        for kind, (change, code) in changes.items():
            for action in ('preflight', 'install', 'check', 'rollback'):
                with self.subTest(kind=kind, action=action):
                    host, api, e = self.ready()
                    change(api)
                    self.refuses(code, getattr(e, action))
                    self.assertEqual(api.calls, [])

    def test_names_that_give_no_access_are_not_compared_but_the_ones_in_use_are(self):
        def named(name):
            value = graph()
            catalog = value['catalog']
            catalog['roles'].append({'id': 9, 'name': name, 'users': [], 'policies': [], 'rules': []})
            catalog['policies'].append({'id': 999, 'name': name, 'roles': [], 'policy': {
                'actions': ['agent:read'], 'resources': ['agent:id:*'], 'effect': 'allow'}})
            catalog['rules'][0]['name'] = name
            return value

        host, api, e = self.ready()
        e.expected, api.value = digest(named('reviewed')), named('renamed')
        e.preflight()
        for kind, field, code in (('users', 'username', 'NAMED_RESOURCE'),
                                  ('roles', 'name', 'NAMED_RESOURCE'),
                                  ('policies', 'name', 'READONLY_POLICY_SET')):
            host, api, e = self.ready()
            api.value['catalog'][kind][0][field] = 'renamed'
            with self.subTest(kind=kind):
                self.refuses(code, e.preflight)

    def test_the_server_token_lifetime_is_not_checked_and_never_blocks_an_action(self):
        # So a PASS says nothing about when an already issued token expires.
        for seconds in (900, 1800):
            host, api, e = self.ready()
            api.value['config']['auth_token_exp_timeout'] = seconds
            with self.subTest(seconds=seconds):
                for action in (e.preflight, e.install, e.check, e.rollback):
                    action()
                self.assertEqual(len(api.calls), 4)

    def test_readonly_is_found_by_name_and_the_pinned_lab_baseline_is_enforced(self):
        host, api, e = self.ready()
        self.assertEqual(e.state(), (8, None))
        e.expected = m.OBSERVED
        self.refuses('BASELINE_CHANGED', e.install)
        self.assertEqual(api.calls, [])

    def test_state_reports_distinguish_absent_and_present(self):
        host, api, e = self.ready()
        self.refuses('NOT_INSTALLED', e.check)
        api.add()
        self.refuses('NOT_INSTALLED', e.check)  # Created but not linked gives no access.
        self.refuses('RULE_PRESENT', e.preflight)

    def test_changed_dashboard_settings_block_access_before_a_write_but_not_removal(self):
        tenancy, listed = UI.splitlines(keepends=True)[1:]
        for name, raw, code in (
                ('analyst listed', UI.replace(b'"]', b'", "alertmind_socanalyst_ro"]'), 'UI_LABEL_PRESENT'),
                ('empty list', UI.replace(b'"kibana_read_only"', b''), 'UI_SETTINGS'),
                ('other label', UI.replace(b'kibana_read_only', b'other'), 'UI_SETTINGS'),
                ('extra label', UI.replace(b'"]', b'", "other"]'), 'UI_SETTINGS'),
                ('text, not a list', UI.replace(b'["kibana_read_only"]', b'kibana_read_only'), 'UI_SETTINGS'),
                ('list missing', UI.replace(listed, b''), 'UI_SETTINGS'),
                ('list given twice', UI + b'opensearch_security: {readonly_mode.roles: [kibana_read_only]}\n',
                 'UI_SETTINGS'),
                ('tenancy on', UI.replace(b'false', b'true'), 'UI_SETTINGS'),
                ('tenancy as text', UI.replace(b'false', b'"false"'), 'UI_SETTINGS'),
                ('tenancy missing', UI.replace(tenancy, b''), 'UI_SETTINGS'),
                ('tenancy given twice', UI + tenancy, 'UI_SETTINGS'),
                ('no mapping', b'- SECRET\n', 'UI_SETTINGS'),
                ('broken YAML', UI + b'SECRET: [\n', 'UI_SETTINGS'),
                ('not UTF-8', UI + b'# \xff\n', 'UI_SETTINGS'), ('empty file', b'', 'UI_SETTINGS')):
            for action in ('preflight', 'install', 'check'):
                with self.subTest(name=name, action=action):
                    host, api, e = self.ready()
                    host.files[m.UI] = raw
                    self.refuses(code, getattr(e, action))
                    self.assertEqual(api.calls, [])
            with self.subTest(name=name, action='rollback'):
                host, api, e = self.ready()
                e.install()
                host.files[m.UI] = raw
                e.rollback()
                self.assertEqual(api.value, graph())

    def test_every_clear_spelling_of_the_reviewed_dashboard_settings_is_accepted(self):
        for raw in (
                UI, UI + b'# alertmind_socanalyst_ro was listed here until the October rollback\n',
                b'opensearch_security:\n  multitenancy: {enabled: false}\n'
                b'  readonly_mode:\n    roles:\n      - kibana_read_only\n',
                b'opensearch_security.multitenancy:\n  enabled: false\n'
                b'opensearch_security: {readonly_mode.roles: [kibana_read_only]}\n'):
            with self.subTest(raw=raw):
                host, api, e = self.ready()
                host.files[m.UI] = raw
                e.preflight()

    def test_unhealthy_dashboard_path_blocks_access_but_not_removal(self):
        def inhibited(host):
            compact.inhibit(host)

        services = [(unit, lambda h, u=unit: setattr(h, 'down', (u,)), 'SERVICE_HEALTH')
                    for unit in ('wazuh-indexer', 'wazuh-manager', 'filebeat', 'wazuh-dashboard')]
        for name, change, code in (
                *services,
                ('client', lambda h: h.files.update({compact.CLIENT: ORIGINAL}), 'INSTALLED_CLIENT'),
                ('package', lambda h: setattr(h, 'version_ok', False), 'PACKAGE'),
                ('inhibited', inhibited, 'DROPINS')):
            with self.subTest(name=name):
                host, api, e = self.ready()
                e.install()
                change(host)
                for action in (e.preflight, e.install, e.check):
                    self.refuses(code, action)
                self.assertEqual(len(api.calls), 2)
                e.rollback()
                self.assertEqual(api.value, graph())


class RoleIndexer(FakeIndexer):
    """The GET-only fake with the previous role live, as it is in the lab."""
    server = server

    def __init__(self, username='admin', live='previous'):
        super().__init__(username)
        self.set(live)

    def set(self, name):
        self.records[m.ROLE_ROUTE][m.ROLE].update(copy.deepcopy(ROLES[name]))

    def request(self, method, path):
        if self.username == 'admin' and path in baseline.SEARCH.values():
            return search(4)  # The administrator sees every agent.
        return super().request(method, path)


class FakeRole(m.IndexerRole):
    """Real decisions; only the two extra requests are answered from the fake."""
    def __init__(self, live='previous', analyst=True):
        super().__init__(baseline, (EXPECTED, PRESERVED), ROLES, RoleIndexer(live=live),
                         RoleIndexer('socanalyst') if analyst else None)
        self.puts, self.status, self.fault = [], None, None
        self.saved = search(12)

    def exchange(self, client, method, path, body=None):
        if method == 'PUT':
            assert (client.username, path) == ('admin', m.ROLE_ROUTE)
            self.puts.append(json.loads(body))
            if self.fault == 'refused':
                return 500, None
            if self.fault != 'ignored':
                self.admin.records[path][m.ROLE].update(self.puts[-1])
            if self.fault == 'lost':
                raise TimeoutError('SECRET-RAW-ERROR')
            return 200, {'status': 'OK'}
        assert (client.username, method, path) == ('socanalyst', 'GET', m.SAVED_OBJECTS)
        readable = len(self.admin.records[m.ROLE_ROUTE][m.ROLE]['index_permissions']) == 2
        status = self.status or (200 if readable else 403)
        return status, self.saved if status == 200 else None


class IndexerRoleTests(unittest.TestCase):
    def refuses(self, code, action):
        with self.assertRaises((m.HumanError, baseline.BaselineError)) as caught:
            action()
        self.assertEqual(str(caught.exception), code)

    def test_new_role_adds_only_saved_object_reads_to_the_previous_role(self):
        before, after = copy.deepcopy(ROLES['previous']), copy.deepcopy(ROLES['current'])
        added = after['index_permissions'].pop()
        self.assertEqual(after, before)
        self.assertEqual(added, {
            'index_patterns': ['.kibana'], 'dls': '', 'fls': [], 'masked_fields': [],
            'allowed_actions': ['indices:data/read/get', 'indices:data/read/mget*',
                                'indices:data/read/search']})
        self.assertTrue(all(baseline.readonly_action(a) for a in added['allowed_actions']))

    def test_install_check_and_rollback_change_one_role_and_nothing_else(self):
        role = FakeRole()
        records = copy.deepcopy(role.admin.records)
        role.preflight()
        self.assertEqual(role.puts, [])
        role.install()
        role.check()
        role.install()  # Already current: verified again, not written again.
        self.assertEqual(role.puts, [ROLES['current']])
        role.rollback()
        role.rollback()
        self.assertEqual(role.puts, [ROLES['current'], ROLES['previous']])
        self.assertEqual(role.admin.records, records)

    def test_lost_refused_or_ignored_write_is_never_reported_as_success(self):
        for fault, code in (('lost', 'ROLE_WRITE_UNCONFIRMED'), ('refused', 'ROLE_WRITE_HTTP_500'),
                            ('ignored', 'ROLE_DRIFT')):
            for action, live in (('install', 'previous'), ('rollback', 'current')):
                with self.subTest(fault=fault, action=action):
                    role = FakeRole(live)
                    role.fault = fault
                    self.refuses(code, getattr(role, action))
                    role.fault = None
                    getattr(role, action)()
                    self.assertEqual(role.live(), 'current' if action == 'install' else 'previous')

    def test_unknown_role_or_any_other_grant_drift_refuses_before_a_write(self):
        def third(records):
            records[m.ROLE_ROUTE][m.ROLE]['cluster_permissions'] = ['all_access']

        def extra(records):
            records[m.ROLE_ROUTE][m.ROLE]['new_permission'] = ['*']

        def mapping(records):
            records['/_plugins/_security/api/rolesmapping/' + m.ROLE][m.ROLE]['users'].append('other')

        def assistant(records):
            name = 'alertmind_assistant_alerts_ro'
            records['/_plugins/_security/api/roles/' + name][name]['cluster_permissions'] = ['read']

        for change, code in ((third, 'ROLE_DRIFT'), (extra, 'ROLE_DRIFT'), (mapping, 'MAPPING_DRIFT'),
                             (assistant, 'ROLE_DRIFT'), (lambda r: r[m.ROLE_ROUTE].clear(), 'ROLE_MISSING')):
            # Whichever role is live, the drift is named, never only "not installed".
            for action, live in (('preflight', 'previous'), ('install', 'previous'), ('install', 'current'),
                                 ('check', 'previous'), ('check', 'current'),
                                 ('rollback', 'previous'), ('rollback', 'current')):
                with self.subTest(code=code, action=action, live=live):
                    role = FakeRole(live)
                    change(role.admin.records)
                    self.refuses(code, getattr(role, action))
                    self.assertEqual(role.puts, [])

    def test_preflight_expects_the_refused_read_and_check_the_allowed_read(self):
        self.refuses('ROLE_ALREADY_CHANGED', FakeRole('current').preflight)
        self.refuses('NOT_INSTALLED', FakeRole('previous').check)
        for action, live, status in (('preflight', 'previous', 200), ('preflight', 'previous', 404),
                                     ('check', 'current', 403)):
            role = FakeRole(live)
            role.status = status
            self.refuses(f'SAVED_OBJECTS_HTTP_{status}', getattr(role, action))
        role = FakeRole('current')
        role.saved = search(0)
        self.refuses('SAVED_OBJECTS_EMPTY', role.check)

    def test_check_keeps_the_agent_scope_with_an_administrator_control(self):
        for client, path in (('analyst', '000'), ('admin', '000'), ('analyst', '001')):
            role = FakeRole('current')
            target = getattr(role, client)
            ordinary = target.request
            # Analyst sees agent 000, or the administrator control is empty, or 001 is gone.
            value = search(5 if (client, path) == ('analyst', '000') else 0)
            target.request = lambda method, p, o=ordinary, v=value, q=baseline.SEARCH[path]: (
                copy.deepcopy(v) if p == q else o(method, p))
            with self.subTest(client=client, agent=path):
                self.refuses('DLS_CONTROL', role.check)


class WireTests(unittest.TestCase):
    def test_server_routes_are_fixed_to_one_rule_and_one_role(self):
        self.assertEqual(m.API.route('create', 8, None), ('POST', '/security/rules', m.PAYLOAD))
        self.assertEqual(m.API.route('link', 8, 105)[1], '/security/roles/8/rules?rule_ids=105')
        for action, role, rule, code in (
                ('update', 8, 105, 'WRITE_ROUTE'), ('delete', 8, 1, 'RULE_ID'), ('delete', 8, 'all', 'RULE_ID'),
                ('delete', 8, True, 'RULE_ID'), ('link', True, 105, 'ROLE_ID'), ('link', 0, 105, 'ROLE_ID'),
                ('create', 8, 105, 'RULE_ID')):
            with self.subTest(action=action, rule=rule), self.assertRaisesRegex(m.HumanError, f'^{code}$'):
                m.API.route(action, role, rule)

    def server_write(self, raw, token='synthetic.only.token', requests=0, spent=False):
        c = self.client = server.Client(object())
        c.token, c.requests = token, requests
        if spent:
            c.deadline = 0
        self.peer = WirePeer(raw, fragment=3)
        with patch.object(c, 'connect', return_value=self.peer):
            m.API(server, c, 'operator').mutate('create', 8, None)
        return self.peer

    def test_server_write_uses_real_http_framing_and_releases_the_connection(self):
        peer = self.server_write(wire(json.dumps(
            {'error': 0, 'data': page([dict(m.PAYLOAD, id=105, roles=[])])}).encode()))
        self.assertTrue(peer.closed and peer.file.closed)
        self.assertEqual(peer.timeouts_after_release, 0)
        self.assertTrue(self.client.wrote)

    def test_server_write_refuses_every_unexpected_response(self):
        def raw(data, old=b'', new=b''):
            return wire(json.dumps({'error': 0, 'data': data}).encode()).replace(old, new)

        for value, code in (
                (raw(page([{}]), b'200 OK', b'201 OK'), 'WRITE_HTTP_201'),
                (raw(page([{}]), b'200 OK', b'302 OK'), 'WRITE_HTTP_302'),
                (raw(page([{}]), b'200 OK', b'429 OK'), 'WRITE_HTTP_429'),
                (raw(page([{}]), b'application/json', b'text/plain'), 'WRITE_RESPONSE'),
                (raw(page([{}]), b'Connection', b'Content-Encoding: gzip\r\nConnection'), 'WRITE_RESPONSE'),
                (raw(page([], 1)), 'WRITE_PARTIAL'), (raw(page([{}, {}])), 'WRITE_PARTIAL')):
            with self.subTest(code=code):
                with self.assertRaisesRegex(m.HumanError, f'^{code}$'):
                    self.server_write(value)
                self.assertTrue(self.peer.closed and self.peer.file.closed)
                self.assertTrue(self.client.wrote)  # Any status: the Server did get a write.
        good = raw(page([{}]))
        with self.assertRaisesRegex(server.InventoryError, '^DEADLINE$'):
            self.server_write(good, spent=True)
        self.assertTrue(self.peer.closed)
        with self.assertRaisesRegex(m.HumanError, '^AUTH_REQUIRED$'):
            self.server_write(good, token=None)
        self.assertFalse(hasattr(self.client, 'wrote'))
        with self.assertRaisesRegex(m.HumanError, '^REQUEST_LIMIT$'):
            self.server_write(good, requests=100)
        self.assertFalse(hasattr(self.client, 'wrote'))

    def test_server_snapshot_refuses_another_version_or_a_change_between_reads(self):
        from test_server_inventory import FakeAPI as Reader
        self.assertEqual(set(m.API(server, Reader(), 'x').snapshot()),
                         {'catalog', 'me', 'processed', 'config'})
        for path, change, code in (
                ('/', lambda v: v.update(api_version='4.14.8'), 'SERVER_VERSION'),
                ('/security/rules', lambda v: v['affected_items'].clear() or v.update(total_affected_items=0),
                 'CATALOG_DRIFT'),
                ('/security/config', lambda v: v.update(rbac_mode='black'), 'CONTEXT_DRIFT')):
            reader = Reader()
            ordinary, seen = reader.request, []

            def request(method, p):
                value = ordinary(method, p)
                if p.split('?')[0] == path:
                    seen.append(p)
                    if path == '/' or len(seen) == 2:
                        change(value)
                return value
            reader.request = request
            with self.subTest(code=code), self.assertRaisesRegex(m.HumanError, f'^{code}$'):
                m.API(server, reader, 'x').snapshot()

    def indexer(self, method, raw, username=None, path=None, requests=0, spent=False):
        username = username or ('admin' if method == 'PUT' else 'socanalyst')
        path = path or (m.ROLE_ROUTE if method == 'PUT' else m.SAVED_OBJECTS)
        client = self.client = baseline.IndexerClient(server, object(), username, 'synthetic-only')
        client.reader.requests = requests
        if spent:
            client.reader.deadline = 0
        peer, sent = WirePeer(raw), []
        self.peer = peer
        peer.sendall = sent.append
        with patch.object(client, 'connect', return_value=peer):
            result = m.IndexerRole(baseline, (EXPECTED, PRESERVED), ROLES, client).exchange(
                client, method, path, b'{}\n' if method == 'PUT' else None)
        return result, peer, b''.join(sent)

    def test_indexer_requests_send_one_fixed_route_and_never_read_an_error_body(self):
        body = json.dumps({'status': 'OK'}).encode()
        result, peer, sent = self.indexer('PUT', wire(body))
        self.assertEqual(result, (200, {'status': 'OK'}))
        self.assertTrue(sent.startswith(b'PUT /_plugins/_security/api/roles/alertmind_socanalyst_ro HTTP/1.1'))
        self.assertIn(b'Content-Type: application/json', sent)
        self.assertTrue(peer.closed and peer.file.closed)
        self.assertTrue(self.client.wrote)
        result, peer, sent = self.indexer('GET', wire(b'{"reason":"SECRET"}').replace(b'200 OK', b'403 Forbidden'))
        self.assertEqual(result, (403, None))
        self.assertEqual(peer.file.body_reads, 0)
        self.assertNotIn(b'Content-Type', sent)
        self.assertFalse(hasattr(self.client, 'wrote'))

    def test_indexer_refuses_other_routes_responses_and_an_exhausted_budget(self):
        body = wire(b'{}')
        for kwargs, code in (
                ({'method': 'PUT', 'raw': body, 'username': 'socanalyst'}, 'ROUTE'),
                ({'method': 'PUT', 'raw': body, 'path': '/_plugins/_security/api/roles/all_access'}, 'ROUTE'),
                ({'method': 'GET', 'raw': body, 'username': 'admin'}, 'ROUTE'),
                ({'method': 'DELETE', 'raw': body, 'username': 'admin', 'path': m.ROLE_ROUTE}, 'ROUTE'),
                ({'method': 'PUT', 'raw': body, 'requests': 48}, 'REQUEST_LIMIT'),
                ({'method': 'PUT', 'raw': body.replace(b'application/json', b'text/html')}, 'INDEXER_RESPONSE'),
                ({'method': 'PUT', 'raw': body.replace(b'Connection', b'Content-Encoding: gzip\r\nConnection')},
                 'INDEXER_RESPONSE')):
            with self.subTest(code=code), self.assertRaisesRegex(m.HumanError, f'^{code}$'):
                self.indexer(**kwargs)
        self.assertTrue(self.peer.closed and self.peer.file.closed)
        with self.assertRaisesRegex(server.InventoryError, '^DEADLINE$'):
            self.indexer('GET', body, spent=True)
        self.assertTrue(self.peer.closed)


class ConsoleTests(unittest.TestCase):
    """main() with a fake console, connection and state; real gates, output and cleanup."""
    def setUp(self):
        for key, raw in (('ORIGINAL_SHA', ORIGINAL), ('CANDIDATE_SHA', CANDIDATE), ('CERT_SHA', DER)):
            p = patch.object(compact, key, compact.sha(raw))
            p.start()
            self.addCleanup(p.stop)
        self.host, self.api, self.clients, self.prompts = Host(), FakeAPI(), [], []
        self.order = []

    def staged(self, name):
        self.order.append(name)
        path = RBAC / ('broker_tls/' + name if name == 'compact_operator.py' else name)
        raw = path.read_bytes().replace(b'\r\n', b'\n')
        self.assertEqual(hashlib.sha256(raw).hexdigest(), m.PINS[name], name)
        return raw

    def run_main(self, *argv, release='REVIEWED-RELEASED-HUMAN', fail=None, role=None):
        test = self

        class Client(server.Client):
            def request(self, method, path, basic=None):
                self.operation = 'READ_ROOT'

            def wrong_hostname_probe(self):
                test.order.append('hostname rejected')

            def authenticate(self, username, password):
                test.assertEqual((username, password), (OPERATOR, 'PASSWORD-SECRET'))
                test.assertTrue(self.diagnostics)
                # Typing time is not taken from the network budget.
                test.assertGreater(self.deadline, m.time.monotonic() + 200)
                self.operation = 'AUTHENTICATE'
                if fail:
                    raise fail
                self.token = 'TOKEN-SECRET'

        class Indexer(baseline.IndexerClient):
            wrong_hostname_probe = Client.wrong_hostname_probe

            def connect(self, hostname='127.0.0.1'):
                return io.BytesIO()

        def client(kind):
            def make(*args, **kwargs):
                test.clients.append(kind(*args, **kwargs))
                return test.clients[-1]
            return make

        def secret(prompt):
            test.order.append('secret')
            test.prompts.append(prompt)
            return OPERATOR if 'username' in prompt else 'PASSWORD-SECRET'

        modules = {'collect_server_inventory.py': server, 'compact_operator.py': compact,
                   'collect_human_baseline.py': baseline, 'collect_dashboard_inventory.py': inventory}

        def load(name):
            test.order.append('loaded')
            return modules[name]

        def api(module, client, username):
            test.api.client = client
            return test.api

        output = io.StringIO()
        with contextlib.ExitStack() as stack:
            for target, name, value in (
                    (m, 'private_stage', lambda: None), (m, 'source', self.staged),
                    (m, 'load', load), (m, 'OBSERVED', digest(graph())),
                    (m, 'API', api), (compact, 'LinuxHost', lambda: self.host),
                    (server, 'make_context', object), (server, 'Client', client(Client)),
                    (baseline, 'IndexerClient', client(Indexer)), (baseline, 'tls_context', object),
                    (baseline, 'secret', secret)) + (((m, 'IndexerRole', role),) if role else ()):
                stack.enter_context(patch.object(target, name, value))
            stack.enter_context(patch('builtins.input', return_value=release))
            stack.enter_context(contextlib.redirect_stdout(output))
            result = m.main(list(argv))
        text = output.getvalue()
        self.assertNotIn('SECRET', text)
        for value in self.clients:
            self.assertIsNone(value.token)
            self.assertIsNone(getattr(value, 'basic', None))
        return result, text

    def test_server_plane_runs_the_action_and_prints_only_fixed_lines(self):
        result, text = self.run_main('server', 'install')
        self.assertEqual((result, text.splitlines()), (0, [
            'PASS pinned localhost Server TLS and hostname rejection; no credentials sent yet',
            'PUBLIC Server host ID for reviewed acceptance: default',
            'PASS analyst read-only access: server install',
            'STOP POINT: configuration only; analyst acceptance and Phase 1 closure pending']))
        self.assertEqual(len(self.api.calls), 2)
        self.assertEqual(self.run_main('server', 'check')[0], 0)

    def test_stop_line_says_whether_a_write_was_sent(self):
        for action, fault, code, note in (
                ('check', None, 'NOT_INSTALLED', 'no write'),
                ('install', 'create', 'CREATE_UNCONFIRMED', 'a write, access may have changed'),
                ('install', 'link', 'LINK_UNCONFIRMED', 'a write, access may have changed')):
            self.api, self.clients = FakeAPI(), []
            self.api.lost = fault
            with self.subTest(code=code):
                self.assertEqual(self.run_main('server', action)[1].splitlines()[-1], 'STOP analyst '
                                 f'read-only access: {code}; this run sent {note}; no automatic retry')
        # The reply to the link was lost, but the analyst does have access now.
        self.assertEqual(self.run_main('server', 'check')[0], 0)

    def test_rollback_still_works_after_the_tls_patch_was_removed(self):
        self.assertEqual(self.run_main('server', 'install')[0], 0)
        config = self.host.files[compact.CONFIG]
        self.host.files[compact.CONFIG] = config.replace(b'localhost', b'127.0.0.1')
        self.host.files[compact.CLIENT] = ORIGINAL
        self.assertIn('CONFIG_ENDPOINT', self.run_main('server', 'check')[1])
        result, text = self.run_main('server', 'rollback')
        self.assertEqual(result, 0, text)
        self.assertNotIn('PUBLIC Server host ID', text)
        self.assertEqual(self.api.value, graph())

    def test_indexer_plane_asks_for_the_analyst_only_when_it_is_used(self):
        for action, users in (('preflight', ['admin', 'socanalyst']), ('install', ['admin']),
                              ('check', ['admin', 'socanalyst']), ('rollback', ['admin'])):
            seen = []

            class Role:
                def __init__(self, module, inputs, roles, *clients):
                    seen.append(([c.username for c in clients], inputs, roles))

                def __getattr__(self, name):
                    return lambda: seen.append(name)

            self.clients, self.prompts = [], []
            result, text = self.run_main('indexer', action, role=Role)
            with self.subTest(action=action):
                self.assertEqual(result, 0, text)
                self.assertEqual(seen, [(users, (EXPECTED, PRESERVED), ROLES), action])
                self.assertEqual(len(self.prompts), len(users))
                self.assertIn('PASS analyst read-only access: indexer ' + action, text)
                self.assertNotIn('PUBLIC Server host ID', text)

    def test_every_staged_file_and_both_tls_checks_come_before_the_first_secret(self):
        class Role:
            def __init__(self, *args):
                pass

            def install(self):
                pass

        for plane, role in (('server', None), ('indexer', Role)):
            self.order = []
            self.assertEqual(self.run_main(plane, 'install', role=role)[0], 0)
            before = self.order[:self.order.index('secret')]
            with self.subTest(plane=plane):
                self.assertEqual(before[:len(m.PINS)], list(m.PINS))
                self.assertIn('hostname rejected', before)
                self.assertEqual(before.count('loaded'), self.order.count('loaded'))

    def test_wrong_arguments_or_missing_release_stop_before_any_connection(self):
        for argv in ((), ('server',), ('install',), ('server', 'resume'), ('other', 'check'),
                     ('server', 'check', 'extra')):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_main(*argv), (
                    1, 'STOP analyst read-only access: ARGUMENTS; '
                       'this run sent no write; no automatic retry\n'))
        self.assertEqual(self.run_main('server', 'install', release='yes'), (
            1, 'STOP analyst read-only access: RELEASE_GATE; '
               'this run sent no write; no automatic retry\n'))
        self.assertEqual((self.clients, self.prompts, self.api.calls), ([], [], []))

    def test_every_failure_prints_a_fixed_code_or_a_safe_diagnostic(self):
        for error, expected in (
                (m.HumanError('NOT_INSTALLED'), 'NOT_INSTALLED'),
                (compact.CompactError('INSTALLED_CLIENT'), 'INSTALLED_CLIENT'),
                (baseline.BaselineError('ROLE_DRIFT'), 'ROLE_DRIFT'),
                (server.InventoryError('HTTP_STATUS'), 'operation=AUTHENTICATE; code=HTTP_STATUS'),
                (TimeoutError('SECRET'), 'operation=AUTHENTICATE; category=TIMEOUT'),
                (KeyboardInterrupt(), 'operation=AUTHENTICATE; category=INTERRUPTED'),
                (RuntimeError('SECRET'), 'operation=AUTHENTICATE; category=UNEXPECTED_EXCEPTION')):
            self.clients = []
            result, text = self.run_main('server', 'check', fail=error)
            with self.subTest(expected=expected):
                self.assertEqual((result, text.splitlines()[-1]), (1, 'STOP analyst read-only access: '
                                 f'{expected}; this run sent no write; no automatic retry'))
        # No client yet, or nothing loaded yet: still no exception text.
        self.assertEqual(m.reason(TimeoutError('SECRET'), server, compact, baseline, None), 'category=TIMEOUT')
        self.assertEqual(m.reason(OSError('SECRET'), None, None, None, None), 'STARTUP')

    def test_only_root_on_a_console_in_the_exact_private_stage_may_start(self):
        class Here:
            def __str__(self):
                return m.STAGE

        good = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
        def attempt(platform='linux', uid=0, stdin=True, stdout=True, here=Here(), **items):
            with contextlib.ExitStack() as stack:
                for target, name, value in (
                        (m.sys, 'platform', platform), (m, 'HERE', here),
                        (m.sys, 'stdin', SimpleNamespace(isatty=lambda: stdin)),
                        (m.sys, 'stdout', SimpleNamespace(isatty=lambda: stdout)),
                        (m.Path, 'lstat', lambda p: items.get(p.name.replace('-', '_'), good))):
                    stack.enter_context(patch.object(target, name, value))
                stack.enter_context(patch.object(m.os, 'geteuid', lambda: uid, create=True))
                m.private_stage()

        attempt()
        for change in ({'platform': 'win32'}, {'uid': 1000}, {'stdin': False}, {'stdout': False},
                       {'here': ROOT}):
            with self.subTest(change=change), self.assertRaisesRegex(m.HumanError, '^ROOT_STAGE_CONSOLE$'):
                attempt(**change)
        for name in ('root', 'alertmind_broker_tls_compact', 'human_readonly_v2_stage'):
            for change in ({'st_mode': stat.S_IFDIR | 0o755}, {'st_mode': stat.S_IFLNK | 0o700},
                           {'st_uid': 1}, {'st_gid': 1}):
                bad = SimpleNamespace(**{**vars(good), **change})
                with self.subTest(name=name, change=change), self.assertRaisesRegex(
                        m.HumanError, '^STAGE_DIRECTORY$'):
                    attempt(**{name: bad})

    def test_staged_files_need_private_metadata_and_the_reviewed_bytes(self):
        good = SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_nlink=1, st_uid=0, st_gid=0)
        name = 'scope-contract.json'
        raw = self.staged(name)
        with patch.object(m.Path, 'lstat', lambda p: good), patch.object(m.Path, 'read_bytes', lambda p: raw):
            self.assertEqual(m.source(name), raw)
            for change in ({'st_mode': stat.S_IFREG | 0o440}, {'st_mode': stat.S_IFLNK | 0o400},
                           {'st_nlink': 2}, {'st_uid': 1}, {'st_gid': 1}):
                bad = SimpleNamespace(**{**vars(good), **change})
                with self.subTest(change=change), patch.object(m.Path, 'lstat', lambda p: bad), \
                        self.assertRaisesRegex(m.HumanError, '^SOURCE_METADATA$'):
                    m.source(name)
            with patch.dict(m.PINS, {name: '0' * 64}), self.assertRaisesRegex(m.HumanError, '^SOURCE_PIN$'):
                m.source(name)

    def test_load_runs_the_checked_bytes_and_not_the_file_again(self):
        with patch.object(m, 'source', return_value=b"VALUE = __file__, __name__\n") as source:
            value = m.load('collect_server_inventory.py')
        source.assert_called_once_with('collect_server_inventory.py')
        self.assertEqual(value.VALUE, (str(m.HERE / 'collect_server_inventory.py'),
                                       'alertmind_human_collect_server_inventory'))

    def test_public_host_id_is_one_short_safe_name(self):
        self.assertEqual(m.public_host_id(self.host, compact), 'default')
        for name in (b'"bad name"', b'"' + b'x' * 65 + b'"', b'7'):
            self.host.files[compact.CONFIG] = self.host.files[compact.CONFIG].replace(b'default', name)
            with self.subTest(name=name), self.assertRaisesRegex(m.HumanError, '^PUBLIC_HOST_ID$'):
                m.public_host_id(self.host, compact)
            self.host.files[compact.CONFIG] = self.host.files[compact.CONFIG].replace(name, b'default')


class PacketTests(unittest.TestCase):
    def test_packet_deterministic_lf_pinned_reuse_exact_stage_and_python310_syntax(self):
        runbook = (ROOT / 'docs/runbooks/rbac-human-readonly-deployment.md').read_text()
        public_build = runbook.split('```powershell\n', 1)[1].split('```', 1)[0]
        self.assertTrue(public_build.startswith('$HumanReadonlyPacket = '))
        self.assertIn('--output $HumanReadonlyPacket', public_build)
        self.assertIn('[IO.File]::ReadAllBytes($HumanReadonlyPacket)', runbook)
        if os.name == 'nt' and shutil.which('powershell'):
            # No builder execution: exercise the retained variable's real PS scope.
            script = ('function python { $global:LASTEXITCODE = 0 }\n' + public_build +
                      '\nif (-not $HumanReadonlyPacket.EndsWith(".json")) { throw "PACKET_SCOPE" }')
            result = subprocess.run(['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        with tempfile.TemporaryDirectory() as folder:
            one, two = Path(folder) / 'one.json', Path(folder) / 'two.json'
            pin = b.build(one)
            self.assertEqual(b.build(two), pin)
            self.assertEqual(one.read_bytes(), two.read_bytes())
            files = staging.decode(one.read_bytes(), pin)
            self.assertEqual(set(files), set(staging.NAMES))
            self.assertEqual({n: hashlib.sha256(files[n]).hexdigest() for n in m.PINS}, m.PINS)
            for name in staging.NAMES:
                self.assertNotIn(b'\r', files[name])
                if name.endswith('.py'): ast.parse(files[name], feature_version=(3, 10))
            with self.assertRaises(ValueError):
                staging.decode(one.read_bytes(), '0' * 64)
            with self.assertRaises(FileExistsError):
                b.build(one)

    def test_builder_refuses_a_file_that_differs_from_the_operator_pin(self):
        operator = (RBAC / b.OPERATOR).read_bytes()
        self.assertEqual(b.pins(operator), m.PINS)
        with self.assertRaisesRegex(ValueError, 'PINS'):
            b.pins(b'OTHER = {}\n')
        with tempfile.TemporaryDirectory() as folder:
            for name in m.PINS:
                ordinary = b.content
                with self.subTest(name=name), patch.object(
                        b, 'content', lambda n: ordinary(n) + (b'\n' if n == name else b'')), \
                        self.assertRaisesRegex(ValueError, 'REUSED_SOURCE_CHANGED'):
                    b.build(Path(folder) / (name + '.packet'))

    def test_staging_refuses_every_malformed_packet(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'packet.json'
            b.build(path)
            good = json.loads(path.read_bytes())

        def refused(value):
            raw = value if type(value) is bytes else json.dumps(value).encode()
            with self.assertRaises((ValueError, SyntaxError)):
                staging.decode(raw, hashlib.sha256(raw).hexdigest())

        def entry(index, **changes):
            value = copy.deepcopy(good)
            value['files'][index].update(changes)
            return value

        def content(index, raw):
            return entry(index, base64=base64.b64encode(raw).decode(), sha256=hashlib.sha256(raw).hexdigest())

        staging.decode(json.dumps(good).encode(), hashlib.sha256(json.dumps(good).encode()).hexdigest())
        for change in ({'schema': 2}, {'schema': True}, {'scope': 'other'}, {'review_status': 'approved'},
                       {'extra': 1}, {'files': good['files'][:-1]}, {'files': 'x' * len(good['files'])}):
            with self.subTest(change=list(change)):
                refused({**good, **change})
        first = base64.b64decode(good['files'][0]['base64'])
        for value in (entry(0, name='other.py'), entry(0, name=good['files'][1]['name']), entry(0, extra=1),
                      entry(0, sha256='0' * 64), content(0, first + b'# changed\n'), content(0, b''),
                      content(0, first.replace(b'\n', b'\r\n')), content(0, first.rstrip(b'\n')),
                      content(0, b'def broken(:\n'), content(0, b'#' * 131072 + b'\n')):
            refused(value)
        refused(json.dumps(good).encode().replace(b'"schema"', b'"schema": 1, "schema"', 1))
        refused(json.dumps(good).encode() + b' ' * 262144)

    def test_staging_input_reads_controlling_tty_not_heredoc_stdin(self):
        tty = io.StringIO('review\n')
        with patch('sys.stdin', io.StringIO('source-only\n')):
            self.assertEqual(staging.line(tty, 20), 'review')
        for raw in ('', 'no-newline', 'x' * 30 + '\n'):
            with self.assertRaises(ValueError):
                staging.line(io.StringIO(raw), 20)
        with self.assertRaises(OSError), patch('builtins.open', side_effect=OSError('no tty')):
            # main converts this to static failure, with no stage writes.
            open('/dev/tty')

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux staging flags')
    def test_staging_writes_the_exact_private_files_once_and_only_after_every_gate(self):
        umask = os.umask(0o022)
        self.addCleanup(os.umask, umask)  # The script tightens it for its own process.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder) / 'stage'
            digest = b.build(Path(folder) / 'packet.json')
            raw = (Path(folder) / 'packet.json').read_bytes()
            text = base64.b64encode(raw).decode()
            good = ['REVIEWED-RELEASED-HUMAN-STAGE', digest,
                    *(text[i:i + 76] for i in range(0, len(text), 76)), 'ALERTMIND_PUBLIC_SOURCE_END']
            private = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0, st_gid=0)
            real = Path.stat

            def owned(path, **kwargs):  # Ownership cannot be real without root.
                value = real(path, **kwargs)
                return SimpleNamespace(st_mode=value.st_mode, st_uid=0, st_gid=0)

            def stage(lines, parent=private, uid=0, terminal=True):
                tty = io.StringIO('\n'.join(lines) + '\n')
                tty.isatty = lambda: terminal
                output = io.StringIO()
                with patch.object(staging, 'ROOT', root), patch.object(staging.os, 'geteuid', lambda: uid), \
                        patch.object(Path, 'lstat', lambda p: parent), patch.object(Path, 'stat', owned), \
                        patch('builtins.open', return_value=tty), patch('resource.setrlimit'), \
                        contextlib.redirect_stdout(output):
                    return staging.main(), output.getvalue()

            for change in ({'lines': ['no', *good[1:]]}, {'lines': [good[0], '0' * 64, *good[2:]]},
                           {'lines': [good[0], 'not a digest', *good[2:]]},
                           {'lines': [*good[:2], 'not base64!', *good[2:]]}, {'lines': good[:-1]},
                           {'lines': [*good[:2], *['QUJD' * 60] * 1500, good[-1]]},
                           {'uid': 1000}, {'terminal': False},
                           {'parent': SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)}):
                result, printed = stage(**{'lines': good, **change})
                self.assertEqual(result, 1)
                self.assertIn('STOP: human public staging refused', printed)
                self.assertFalse(root.exists())
            result, printed = stage(good)
            self.assertEqual(result, 0, printed)
            self.assertIn('PASS reviewed public packet SHA-256: ' + digest, printed)
            self.assertEqual({p.name: p.read_bytes() for p in root.iterdir()}, staging.decode(raw, digest))
            self.assertEqual({stat.S_IMODE(real(p).st_mode) for p in root.iterdir()}, {0o400})
            self.assertEqual(stat.S_IMODE(real(root).st_mode), 0o700)
            self.assertEqual(stage(good)[0], 1)  # An existing stage is never replaced.

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux controlling-terminal staging regression')
    def test_real_staging_public_input_uses_tty_while_source_stdin_is_at_eof(self):
        import errno
        import pty
        import select
        import signal
        import time
        # Only the input function executes, unprivileged. No decoding/root files.
        prefix = 'import sys\n' + '\n'.join((ROOT / 'siem/rbac/stage_human_readonly.py').read_text()
                                           .split('def main():', 1)[0].splitlines())
        code = prefix + "\nwith open('/dev/tty', encoding='ascii') as tty:\n print('PUBLIC_READY', flush=True)\n assert line(tty, 20) == 'public-only'\nprint('TTY_INPUT_OK', flush=True)\n"
        source_read, source_write = os.pipe()
        os.write(source_write, code.encode()); os.close(source_write)
        pid, master = pty.fork()
        if pid == 0:
            try:
                os.dup2(source_read, 0); os.close(source_read)
                os.execv(sys.executable, [sys.executable, '-I', '-B', '-'])
            except BaseException:
                os._exit(127)
        os.close(source_read)
        reaped, output, sent = False, bytearray(), False
        deadline = time.monotonic() + 10
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], .1)
                if ready:
                    try: chunk = os.read(master, 4096)
                    except OSError as error:
                        if error.errno != errno.EIO: raise
                        break
                    if not chunk: break
                    output.extend(chunk)
                    if b'PUBLIC_READY' in output and not sent:
                        os.write(master, b'public-only\n'); sent = True
                ended, status = os.waitpid(pid, os.WNOHANG)
                if ended:
                    reaped = True
                    self.assertEqual(os.waitstatus_to_exitcode(status), 0)
                    break
            self.assertIn(b'TTY_INPUT_OK', output)
        finally:
            if not reaped:
                ended, status = os.waitpid(pid, os.WNOHANG)
                if not ended:
                    os.kill(pid, signal.SIGKILL)
                    ended, status = os.waitpid(pid, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            os.close(master)


NODE = shutil.which('node')
if NODE is None:
    candidate = Path.home() / '.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe'
    NODE = str(candidate) if candidate.exists() else None


@unittest.skipUnless(NODE, 'Node required for synthetic browser execution')
class HumanBrowserAcceptanceTests(unittest.TestCase):
    def run_js(self, variant='success'):
        policy = {'rbac_mode': 'white'}
        for actions, resources in server.READONLY.values():
            for action in actions:
                policy.setdefault(action, {}).update({r: 'allow' for r in resources})
        account = {'user_name': 'socanalyst', 'is_reserved': False, 'is_hidden': False,
                   'is_internal_user': True, 'user_requested_tenant': None, 'backend_roles': [],
                   'custom_attribute_names': [], 'tenants': {}, 'roles': [m.ROLE]}
        harness = r'''
const fs = require('fs'), vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const account = input.account, policy = input.policy, calls = [], logs = [];
const variant = input.variant;
if (variant === 'elevated') policy['security:create'] = {'*:*:*': 'allow'};
if (variant === 'wrong-account') account.roles.push('all_access');
if (variant === 'backend-roles') account.backend_roles.push('unexpected');
const empty = {total_failed_items: 0, failed_items: [], total_affected_items: 0, affected_items: []};
const origin = variant === 'origin' ? 'https://other.invalid' : 'https://127.0.0.1';
let prompts = 0, accountReads = 0, policyReads = 0;
const sandbox = {location: {origin}, AbortController, TextDecoder,
  Uint8Array, setTimeout, clearTimeout, prompt: () => ++prompts === 1 ?
    (variant === 'release' ? 'WRONG' : 'RELEASED-SAFE-ACCEPTANCE') : 'default',
  console: {log: x => logs.push(x)},
  fetch: async (url, options) => {
    const request = options.body ? JSON.parse(options.body) : null;
    calls.push([url, request]);
    let status = 200, body;
    if (!request) {
      accountReads++;
      body = {total: 9, data: accountReads === 2 && variant === 'account-drift' ?
        {...account, user_requested_tenant: 'changed'} : account};
    } else if (request.path === '/security/users/me/policies') {
      policyReads++;
      body = {error: variant === 'policy-error' ? 4000 : 0,
        data: policyReads === 2 && variant === 'policy-drift' ? {} : policy};
    } else if (request.path === '/agents?limit=1&select=id') {
      body = {error: 0, data: {...empty, total_affected_items: variant === 'agents-zero' ? 0 : 3,
        affected_items: [{id: '001'}]}};
    } else if (request.method === 'GET' && request.path === '/security/rules?limit=1') {
      // Wazuh v4.14.7 decorators.py:439-466 filters an implicit rule list.
      body = {error: 0, data: empty};
    } else if ((request.method === 'GET' && request.path === '/security/config') ||
               (request.method === 'POST' && request.path === '/security/rules')) {
      // Packaged OSD response_adapter.js toError exposes the Boom envelope.
      // The Server's numeric code is absent, including on genuine denials.
      status = 403;
      body = {statusCode: 403, error: 'Forbidden', message: 'Permission denied: Resource type: *:*'};
      const leg = request.method === 'GET' ? 'read' : 'write';
      if (variant === leg + '-filtered') {status = 200; body = {error: 0, data: empty};}
      if (variant === leg + '-wrong-status') status = 401;
      if (variant === leg + '-status-code') body.statusCode = 401;
      if (variant === leg + '-error') body.error = 'Unauthorized';
      if (variant === leg + '-detail') body.message += ' SECRET-RAW-ERROR';
      if (variant === leg + '-extra') body.detail = 'SECRET-RAW-ERROR';
      if (variant === leg + '-raw4000') body = {error: 4000, detail: 'SECRET-RAW-ERROR'};
      if (variant === leg + '-generic403') body = {statusCode: 403, error: 'Forbidden', message: 'Forbidden'};
      if (variant === leg + '-validation') {status = 400; body = {statusCode: 400, error: 'Bad Request'};}
      if (variant === leg + '-proxy500') {status = 500; body = {statusCode: 500, error: 'Internal Server Error'};}
      if (variant === 'write-duplicate' && leg === 'write') {
        status = 200; body = {error: 0, data: {...empty, total_failed_items: 1,
          failed_items: [{error: {code: 4005}}]}};
      }
    } else {
      throw new Error('Unexpected fixture route');
    }
    const data = new TextEncoder().encode(JSON.stringify(body) +
      (variant === 'size' ? ' '.repeat(65536) : ''));
    let used = false;
    return {status, url: origin + url, type: 'basic',
      headers: {get: () => 'application/json'}, body: {getReader: () => ({
        read: async () => used ? {done: true} : (used = true, {done: false, value: data}),
        cancel: async () => {}, releaseLock: () => {}})}};
  }};
vm.runInNewContext(input.source, sandbox).then(() => console.log(JSON.stringify({calls, logs})));
'''
        result = subprocess.run([NODE, '-e', harness], input=json.dumps({
            'account': account, 'policy': policy, 'variant': variant,
            'source': (ROOT / 'siem/rbac/human_readonly_acceptance.js').read_text(encoding='utf-8')}).encode(),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return json.loads(result.stdout)

    def test_actual_session_paths_exact_policy_positive_control_and_fail_safe_duplicate(self):
        result = self.run_js()
        self.assertEqual(len(result['logs']), 1)
        self.assertTrue(result['logs'][0].startswith('{'), result['logs'][0])
        value = json.loads(result['logs'][0])
        self.assertEqual(value['schema'], 2)
        self.assertTrue(value['effective_readonly_policy_exact'])
        self.assertEqual(value['security_config_read_http'], 403)
        self.assertEqual(value['duplicate_rule_create_http'], 403)
        self.assertTrue(value['dashboard_denial_detail_matched'])
        self.assertTrue(value['account_and_policy_equal_before_after'])
        self.assertNotIn('server_permission_error', value)
        calls = [c[1] for c in result['calls'] if c[1]]
        self.assertEqual([(c['method'], c['path']) for c in calls], [
            ('GET', '/security/users/me/policies'), ('GET', '/agents?limit=1&select=id'),
            ('GET', '/security/config'), ('POST', '/security/rules'),
            ('GET', '/security/users/me/policies')])
        self.assertEqual(sum(c[0] == '/api/v1/configuration/account' for c in result['calls']), 2)
        self.assertEqual(calls[3]['body']['body'], m.PAYLOAD)
        self.assertTrue(all(c['body']['devTools'] for c in calls))
        self.assertNotIn('SECRET-RAW-ERROR', '|'.join(result['logs']))

    def test_auth_validation_duplicate_partial_or_proxy_failures_are_never_denial_pass(self):
        cases = {
            'origin': ('ORIGIN', 0), 'release': ('RELEASE', 0), 'size': ('SIZE', 1),
            'wrong-account': ('ACCOUNT', 1), 'backend-roles': ('ACCOUNT', 1),
            'elevated': ('POLICY', 2), 'policy-error': ('READ', 2), 'agents-zero': ('READ', 3),
            'policy-drift': ('DRIFT', 6), 'account-drift': ('DRIFT', 7),
            'write-duplicate': ('DENIAL', 5),
        }
        for leg, count in (('read', 4), ('write', 5)):
            for failure in ('filtered', 'wrong-status', 'status-code', 'error', 'detail',
                            'extra', 'raw4000', 'generic403', 'validation', 'proxy500'):
                cases[f'{leg}-{failure}'] = ('DENIAL', count)
        for variant, (code, count) in cases.items():
            with self.subTest(variant=variant):
                result = self.run_js(variant)
                self.assertEqual(len(result['logs']), 1)
                self.assertTrue(result['logs'][0].startswith(f'STOP human acceptance: {code};'))
                self.assertNotIn('SECRET', result['logs'][0])
                self.assertEqual(len(result['calls']), count)
                posts = [c[1] for c in result['calls'] if c[1] and c[1]['method'] == 'POST']
                self.assertEqual(len(posts), int(count >= 5))


if __name__ == '__main__':
    unittest.main()
