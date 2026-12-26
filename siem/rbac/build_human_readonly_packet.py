"""Build a public review packet; never import/execute the operator or access a VM."""
import argparse
import ast
import base64
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPERATOR = 'human_readonly_operator.py'
SCOPE = 'socanalyst-server-rule-and-saved-objects-read; not execution release'


def pins(raw):
    """The operator's own table names and pins every other file in the packet."""
    for node in ast.parse(raw, filename=OPERATOR, feature_version=(3, 10)).body:
        if isinstance(node, ast.Assign) and [getattr(t, 'id', None) for t in node.targets] == ['PINS']:
            return ast.literal_eval(node.value)
    raise ValueError('PINS')


def content(name):
    path = HERE / ('broker_tls/' + name if name == 'compact_operator.py' else name)
    raw = path.read_bytes().replace(b'\r\n', b'\n')
    if not 0 < len(raw) <= 131072 or b'\r' in raw or not raw.endswith(b'\n'):
        raise ValueError('TEXT_SIZE')
    if name.endswith('.py'):
        ast.parse(raw, filename=name, feature_version=(3, 10))
        compile(raw, name, 'exec')  # Syntax, not execution.
    else:
        json.loads(raw)
    return raw


def build(output):
    payloads = {OPERATOR: content(OPERATOR)}
    for name, pin in pins(payloads[OPERATOR]).items():
        payloads[name] = content(name)
        if hashlib.sha256(payloads[name]).hexdigest() != pin:
            raise ValueError('REUSED_SOURCE_CHANGED')
    payloads['SHA256SUMS'] = ''.join(hashlib.sha256(raw).hexdigest() + '  ' + name + '\n'
                                    for name, raw in payloads.items()).encode('ascii')
    packet = {'schema': 1, 'scope': SCOPE, 'review_status': 'awaiting-focused-review',
              'files': [{'name': name, 'sha256': hashlib.sha256(raw).hexdigest(),
                         'base64': base64.b64encode(raw).decode('ascii')}
                        for name, raw in payloads.items()]}
    raw = (json.dumps(packet, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    if len(raw) > 262144:
        raise ValueError('PACKET_SIZE')
    with output.open('xb') as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        digest = build(args.output)
    except Exception:
        raise SystemExit('STOP: public human packet unavailable; retain partial output') from None
    print('PASS public human readonly packet SHA-256: ' + digest)
    print('STOP POINT: build only; no staging, authentication, permission or service action released')


if __name__ == '__main__':
    main()
