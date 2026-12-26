"""Review-gated read-only access for the human analyst. No execution release.

Two independent changes, each with preflight, install, check and rollback:
  server   one exact Wazuh Server rule, linked to the built-in readonly role
  indexer  one added block in the existing Indexer role: read saved objects
Nothing else is written: no Dashboard file, service, user, policy or credential.
Nothing is stored on disk. Each action reads the complete live state, refuses
any grant that differs from the reviewed baseline, and writes only what is still
missing. After an interruption, the same action continues from the real state.
"""
import copy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
import types

HERE = Path(__file__).resolve().parent
STAGE = '/root/alertmind-broker-tls-compact/human-readonly-v2-stage'
UI = '/etc/wazuh-dashboard/opensearch_dashboards.yml'
ROLE = 'alertmind_socanalyst_ro'
NAME = 'alertmind_socanalyst_server_ro'
PREDICATE = {'MATCH': {'user_name': 'socanalyst'}}
PAYLOAD = {'name': NAME, 'rule': PREDICATE}
OBSERVED = 'd3db272c808ddb23c7532530c096087a7b336481b6503bc783cf390111c4f046'
ROLE_ROUTE = '/_plugins/_security/api/roles/' + ROLE
SAVED_OBJECTS = '/.kibana/_search?size=0&track_total_hits=true'
ROLE_FILES = {'previous': 'indexer-role_socanalyst_ro.json',
              'current': 'indexer-role_socanalyst_ro_saved_objects.json'}
PINS = {
    'collect_server_inventory.py': '96e64194cbed95a5cd8526e9f76c7f38432c8061c29f9fe1c8d7239a340a030e',
    'collect_human_baseline.py': '88700ba48990af11311643a0eb115eb34606a854893fe90fd167b269a560f3f1',
    'compact_operator.py': '2200ccbe60fa347039ede8e7b627041056e21f2bdaed6755b7964e9529c48942',
    'collect_dashboard_inventory.py': 'feadd2da112b13def8d86bf03ab7f48102a2375b2b4ade158161168eb6bef8ca',
    'indexer-role_socanalyst_ro.json': 'f016fcfa9af1fbbd090525297cf2d77416e6df8b8050c9d195dcab1ffb54a2e0',
    'indexer-role_socanalyst_ro_saved_objects.json': 'f944a221327d9f3bf0eadf9602b5d782e389f571f09be5918cb60f6cd347a3c1',
    'indexer-role-mapping_socanalyst_ro.json': '2e4b1f7d73db8fca1924f96c42cfd49700228ae1f2faa5d9c21bb2541764a168',
    'indexer-role_assistant_alerts_ro.json': 'b34abdd0d1be4c003e78c2231f8fc48f533b2430c6a436870a24009199bf890f',
    'indexer-role-mapping_assistant_alerts_ro.json': 'a9b6095beca58291c48747cbaf3aa7e0144ce829fd2bd346ac3cc1b819ad162c',
    'scope-contract.json': 'b322a929a7a7423c1f029076469ee2e943036472b62fa493a32f71ca2dfca662',
}
PLANES = ('server', 'indexer')
ACTIONS = ('preflight', 'install', 'check', 'rollback')


class HumanError(Exception):
    """Only fixed codes, never raw config/API/exception text."""


def need(ok, code):
    if not ok:
        raise HumanError(code)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def source(name):
    """Return the reviewed bytes of one staged file, or refuse."""
    path = HERE / name
    item = path.lstat()
    need(stat.S_ISREG(item.st_mode) and item.st_nlink == 1 and
         (item.st_uid, item.st_gid, stat.S_IMODE(item.st_mode)) == (0, 0, 0o400),
         'SOURCE_METADATA')
    raw = path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == PINS[name], 'SOURCE_PIN')
    return raw


def load(name):
    """Run exactly the bytes that were checked, never a second read of the file."""
    module = types.ModuleType('alertmind_human_' + name[:-3])
    module.__file__ = str(HERE / name)
    exec(compile(source(name), module.__file__, 'exec'), module.__dict__)
    return module


class API:
    """Reader stays unchanged; separate narrow, bound writer on the same TLS client."""
    def __init__(self, server, client, username):
        self.s, self.client, self.username = server, client, username

    def snapshot(self):
        c, s = self.client, self.s
        need(c.request('GET', '/').get('api_version') == '4.14.7', 'SERVER_VERSION')
        me = c.request('GET', '/security/users/me')
        processed = c.request('GET', '/security/users/me/policies')
        config = c.request('GET', '/security/config')
        first = {k: s.fetch_collection(c, k) for k in s.COLLECTIONS}
        second = {k: s.fetch_collection(c, k) for k in s.COLLECTIONS}
        need(first == second, 'CATALOG_DRIFT')
        for path, expected in (('/security/users/me', me),
                               ('/security/users/me/policies', processed),
                               ('/security/config', config)):
            need(c.request('GET', path) == expected, 'CONTEXT_DRIFT')
        return {'catalog': first, 'me': me, 'processed': processed, 'config': config}

    @staticmethod
    def route(action, readonly_id, rule_id):
        need(type(readonly_id) is int and 0 < readonly_id < 2**31, 'ROLE_ID')
        if action == 'create':
            need(rule_id is None, 'RULE_ID')
            return 'POST', '/security/rules', PAYLOAD
        need(type(rule_id) is int and 100 <= rule_id < 2**31, 'RULE_ID')
        if action in ('link', 'unlink'):
            return ('POST' if action == 'link' else 'DELETE',
                    f'/security/roles/{readonly_id}/rules?rule_ids={rule_id}', None)
        need(action == 'delete', 'WRITE_ROUTE')
        return 'DELETE', f'/security/rules?rule_ids={rule_id}', None

    def mutate(self, action, readonly_id, rule_id):
        method, path, value = self.route(action, readonly_id, rule_id)
        c = self.client
        need(c.token is not None, 'AUTH_REQUIRED')
        c.requests += 1
        need(c.requests <= 100, 'REQUEST_LIMIT')
        body = encoded(value) if value is not None else None
        peer = c.connect()  # Same pinned peer + localhost verification BEFORE bearer.
        connection = response = None
        try:
            connection = http.client.HTTPConnection('localhost', 55000, timeout=c.timeout())
            connection.sock = peer
            headers = {'Host': 'localhost:55000', 'Accept': 'application/json',
                       'Accept-Encoding': 'identity', 'Connection': 'close',
                       'Authorization': 'Bearer ' + c.token}
            if body is not None:
                headers['Content-Type'] = 'application/json'
            c.wrote = True  # From here on the change may be real, whatever comes back.
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            need(response.status == 200, f'WRITE_HTTP_{response.status}')
            need(response.getheader('Content-Encoding', 'identity') == 'identity' and
                 response.getheader('Content-Type', '').split(';')[0].strip().lower() ==
                 'application/json', 'WRITE_RESPONSE')
            data = self.s.envelope(c.read_body(response, peer))
            total, items = self.s.rows(data)
            need(total == 1 and len(items) == 1, 'WRITE_PARTIAL')
            # Never trust a response as the final state; the caller re-reads the graph.
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            else:
                peer.close()


def own_rule(server, snapshot, username, expected):
    """Set aside our exact rule and its link. All the rest must equal the baseline."""
    value = copy.deepcopy(snapshot)
    catalog = value['catalog']
    readonly = server.named(catalog['roles'], 'name', 'readonly')
    matches = [rule for rule in catalog['rules'] if rule['name'] == NAME]
    need(len(matches) <= 1, 'RULE_COLLISION')
    owned = matches[0] if matches else None
    if owned is not None:
        # Both ID lists must be clean first. A repeated ID would vanish with our own link.
        links, linked = server.identifiers(owned['roles']), server.identifiers(readonly['rules'])
        need(type(owned['id']) is int and 100 <= owned['id'] < 2**31 and
             owned['rule'] == PREDICATE and links in ([], [readonly['id']]), 'RULE_COLLISION')
        need((owned['id'] in linked) == bool(links), 'LINK_MISMATCH')
        catalog['rules'].remove(owned)
        readonly['rules'] = [i for i in linked if i != owned['id']]
    summary = server.summarize(catalog, value['me'], value['processed'], value['config'], username)
    summary['two_pass_observation_equal'] = True
    # The digest covers every ID, link, user, rule condition and policy content. It does
    # not cover the names of other roles, policies and rules, or the token lifetime.
    need(server.digest(summary) == expected, 'BASELINE_CHANGED')
    return readonly['id'], owned


class ServerRule:
    """The analyst's Dashboard login gets the built-in readonly role on the Server."""
    def __init__(self, host, compact, server, inventory, api, expected):
        self.h, self.t, self.s, self.i = host, compact, server, inventory
        self.api, self.expected = api, expected

    def dashboard(self):
        """The analyst's path must be the reviewed one before access is given."""
        h, t = self.h, self.t
        t.wiring(h, False)
        t.installed(h, t.decode_receipt(h.read(t.RECEIPT)))
        for unit in ('wazuh-indexer', 'wazuh-manager', 'filebeat', 'wazuh-dashboard'):
            state = h.run(['/usr/bin/systemctl', 'show', unit, '--property=ActiveState', '--value'])
            need(state.strip() == b'active', 'SERVICE_HEALTH')
        self.settings(h.read(UI, root=False))

    def settings(self, raw):
        """Exactly the reviewed read-only list and tenancy, each given once."""
        try:
            values = self.i.load_config(types.SimpleNamespace(open=lambda mode: io.BytesIO(raw)))
            roles, tenancy = (self.i.resolve_setting(values, 'opensearch_security.' + name)
                              for name in ('readonly_mode.roles', 'multitenancy.enabled'))
        except Exception:  # The file holds secrets, and a parser error can quote them.
            raise HumanError('UI_SETTINGS') from None
        # A listed role loses every app except Home and Dashboards.
        need(not (type(roles) is list and ROLE in roles), 'UI_LABEL_PRESENT')
        need(roles == ['kibana_read_only'] and tenancy is False, 'UI_SETTINGS')

    def state(self):
        return own_rule(self.s, self.api.snapshot(), self.api.username, self.expected)

    def write(self, action, readonly_id, rule_id):
        """Name the failed write. Only the next complete read decides what is true."""
        try:
            self.api.mutate(action, readonly_id, rule_id)
        except HumanError as error:
            raise HumanError(action.upper() + '_' + str(error)) from None
        except (OSError, http.client.HTTPException, self.s.InventoryError):
            raise HumanError(action.upper() + '_UNCONFIRMED') from None

    def preflight(self):
        self.dashboard()
        need(self.state()[1] is None, 'RULE_PRESENT')

    def install(self):
        self.dashboard()
        role, owned = self.state()
        if owned is None:
            self.write('create', role, None)
            role, owned = self.state()
            need(owned is not None, 'CREATE_READBACK')
        if not owned['roles']:
            self.write('link', role, owned['id'])
            role, owned = self.state()
        need(owned is not None and owned['roles'] == [role], 'LINK_READBACK')

    def check(self):
        self.dashboard()
        role, owned = self.state()
        need(owned is not None and owned['roles'] == [role], 'NOT_INSTALLED')

    def rollback(self):
        # Removing access must not depend on the Dashboard, a service or the TLS patch.
        role, owned = self.state()
        if owned is not None and owned['roles']:
            self.write('unlink', role, owned['id'])
            role, owned = self.state()
            need(owned is not None and not owned['roles'], 'UNLINK_READBACK')
        if owned is not None:
            self.write('delete', role, owned['id'])
            role, owned = self.state()
        need(owned is None, 'DELETE_READBACK')


class IndexerRole:
    """One role with two reviewed definitions. Every other grant must stay as it is."""
    def __init__(self, baseline, inputs, roles, admin, analyst=None):
        self.b, self.roles, self.admin, self.analyst = baseline, roles, admin, analyst
        self.expected, self.preserved = inputs

    def exchange(self, client, method, path, body=None):
        """Only the two requests that the reviewed GET-only client does not offer."""
        need((client.username, method, path) in (('admin', 'PUT', ROLE_ROUTE),
                                                 ('socanalyst', 'GET', SAVED_OBJECTS)), 'ROUTE')
        reader = client.reader
        reader.requests += 1
        need(reader.requests <= 48, 'REQUEST_LIMIT')
        peer = client.connect()  # CA, name and exact peer pin before any credential.
        connection = response = None
        try:
            connection = http.client.HTTPConnection('127.0.0.1', 9200, timeout=reader.timeout())
            connection.sock = peer
            headers = {'Host': '127.0.0.1:9200', 'Authorization': 'Basic ' + client.basic,
                       'Accept': 'application/json', 'Accept-Encoding': 'identity',
                       'Connection': 'close'}
            if body is not None:
                headers['Content-Type'] = 'application/json'
                client.wrote = True  # From here on the change may be real, whatever comes back.
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            if response.status != 200:
                return response.status, None  # An error body is never read or printed.
            need(response.getheader('Content-Encoding', 'identity') == 'identity' and
                 response.getheader('Content-Type', '').split(';')[0].strip().lower() ==
                 'application/json', 'INDEXER_RESPONSE')
            return 200, client.server.decode(reader.read_body(response, peer))
        finally:
            if response is not None:
                response.close()
            if connection is not None:
                connection.close()
            else:
                peer.close()

    def live(self):
        """Name the reviewed definition that is live now. Any third one is drift."""
        value = self.admin.request('GET', ROLE_ROUTE).get(ROLE)
        need(type(value) is dict, 'ROLE_MISSING')
        for name, role in self.roles.items():
            if {key: value.get(key) for key in role} == role:
                return name
        raise HumanError('ROLE_DRIFT')

    def verify(self, name):
        """The reviewed roles, mappings, user grants and own_index; only read actions."""
        expected = dict(self.expected)
        expected['socanalyst'] = dict(expected['socanalyst'], role=self.roles[name])
        self.b.administrative_baseline(self.admin, expected, self.preserved)

    def analyst_access(self, readable):
        """As the analyst: own role only, agents 001/002 but not 000, saved objects."""
        zero = self.b.count(self.admin.request('GET', self.b.SEARCH['000']))
        self.b.principal_baseline(self.analyst, zero)
        status, value = self.exchange(self.analyst, 'GET', SAVED_OBJECTS)
        need(status == (200 if readable else 403), f'SAVED_OBJECTS_HTTP_{status}')
        need(not readable or self.b.count(value) > 0, 'SAVED_OBJECTS_EMPTY')

    def change(self, target):
        before = self.live()
        if before != target:
            self.verify(before)
            try:
                status = self.exchange(self.admin, 'PUT', ROLE_ROUTE, encoded(self.roles[target]))[0]
            except (OSError, http.client.HTTPException, self.admin.server.InventoryError):
                raise HumanError('ROLE_WRITE_UNCONFIRMED') from None
            need(status == 200, f'ROLE_WRITE_HTTP_{status}')
        self.verify(target)

    def preflight(self):
        need(self.live() == 'previous', 'ROLE_ALREADY_CHANGED')
        self.verify('previous')
        self.analyst_access(readable=False)

    def install(self):
        self.change('current')

    def check(self):
        live = self.live()
        self.verify(live)  # Only an otherwise reviewed state may be called "not installed".
        need(live == 'current', 'NOT_INSTALLED')
        self.analyst_access(readable=True)

    def rollback(self):
        self.change('previous')


def private_stage():
    """Root on a real console, running from the private stage and nowhere else."""
    need(sys.platform == 'linux' and os.geteuid() == 0 and
         sys.stdin.isatty() and sys.stdout.isatty() and str(HERE) == STAGE, 'ROOT_STAGE_CONSOLE')
    for path in (Path('/root'), Path(STAGE).parent, Path(STAGE)):
        item = path.lstat()
        need(stat.S_ISDIR(item.st_mode) and item.st_uid == item.st_gid == 0
             and stat.S_IMODE(item.st_mode) == 0o700, 'STAGE_DIRECTORY')


def public_host_id(host, compact):
    """The acceptance helper asks for this name. Nothing else in the file is shown."""
    import yaml
    raw = host.read(compact.CONFIG, root=False)
    compact.configuration(raw)
    host_id = next(iter(yaml.safe_load(raw)['hosts'][0]))
    need(type(host_id) is str and re.fullmatch('[A-Za-z0-9_-]{1,64}', host_id), 'PUBLIC_HOST_ID')
    return host_id


def server_plane(action, host, compact, server, baseline, inventory, opened):
    # Rollback needs no Dashboard file, so a changed one cannot block it.
    host_id = None if action == 'rollback' else public_host_id(host, compact)
    client = server.Client(server.make_context(), diagnostics=True)
    opened.append(client)
    client.request('GET', '/')
    client.wrong_hostname_probe()
    print('PASS pinned localhost Server TLS and hostname rejection; no credentials sent yet')
    username = baseline.secret('Existing SERVER administrator username (not Indexer admin): ')
    password = baseline.secret('Existing SERVER administrator password: ')
    client.deadline = time.monotonic() + 240
    client.authenticate(username, password)
    rule = ServerRule(host, compact, server, inventory, API(server, client, username), OBSERVED)
    getattr(rule, action)()
    if host_id is not None:
        print('PUBLIC Server host ID for reviewed acceptance: ' + host_id)


def indexer_plane(action, server, baseline, opened):
    inputs = baseline.public_inputs(server)
    roles = {name: server.decode(source(file)) for name, file in ROLE_FILES.items()}
    context = baseline.tls_context()

    def client(username, password):
        value = baseline.IndexerClient(server, context, username, password)
        opened.append(value)
        return value

    probe = client('admin', 'unused-not-sent')
    probe.wrong_hostname_probe()
    probe.connect().close()
    print('PASS pinned Indexer TLS and hostname rejection; no credentials sent yet')
    secrets = [('admin', baseline.secret('Existing INDEXER admin password: '))]
    if action in ('preflight', 'check'):
        secrets.append(('socanalyst', baseline.secret('Existing socanalyst INDEXER password: ')))
    # Typing time is outside the network budget, which starts with these clients.
    getattr(IndexerRole(baseline, inputs, roles, *(client(*item) for item in secrets)), action)()


def reason(error, server, compact, baseline, client):
    """Fixed codes only: ours, the reused modules', or the reader's safe diagnostics."""
    for kind in (HumanError, getattr(compact, 'CompactError', HumanError),
                 getattr(baseline, 'BaselineError', HumanError)):
        if isinstance(error, kind):
            return str(error)
    if server is None:
        return 'STARTUP'
    return server.failure_details(error, client).removeprefix('operation=NOT_STARTED; ')


def main(argv=None):
    server = compact = baseline = None
    opened = []
    try:
        argv = sys.argv[1:] if argv is None else argv
        need(len(argv) == 2 and argv[0] in PLANES and argv[1] in ACTIONS, 'ARGUMENTS')
        plane, action = argv
        private_stage()
        for name in PINS:
            source(name)
        server, compact, baseline, inventory = map(load, (
            'collect_server_inventory.py', 'compact_operator.py',
            'collect_human_baseline.py', 'collect_dashboard_inventory.py'))
        host = compact.LinuxHost()  # Disables core dumps, establishes private umask.
        need(input('Type REVIEWED-RELEASED-HUMAN only for this separately approved action: ')
             == 'REVIEWED-RELEASED-HUMAN', 'RELEASE_GATE')
        if plane == 'server':
            server_plane(action, host, compact, server, baseline, inventory, opened)
        else:
            indexer_plane(action, server, baseline, opened)
        print('PASS analyst read-only access: ' + plane + ' ' + action)
        print('STOP POINT: configuration only; analyst acceptance and Phase 1 closure pending')
        return 0
    except (Exception, KeyboardInterrupt) as error:
        # A lost reply can hide a write that worked. A STOP never means "no access".
        wrote = any(getattr(client, 'wrote', False) for client in opened)
        print('STOP analyst read-only access: ' +
              reason(error, server, compact, baseline, opened[-1] if opened else None) +
              ('; this run sent a write, access may have changed' if wrote else
               '; this run sent no write') +
              '; no automatic retry')
        return 1
    finally:
        for client in opened:  # Reference release, not secure erasure.
            client.token = client.basic = None


if __name__ == '__main__':
    raise SystemExit(main())
