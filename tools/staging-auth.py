"""Seed an isolated test account and emit a short-lived test-only access token."""
from pathlib import Path
import base64
import datetime
import json
import os
import sqlite3
import sys
import time
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

root = Path('/develop/workspaces/roxy/prf-testdata')
assert root.name == 'prf-testdata'
db = sqlite3.connect(root / 'db.sqlite3')
db.execute("DELETE FROM webauthn_credentials WHERE user_uuid IN (SELECT uuid FROM users WHERE email = ?)", ('roxy-passkey-e2e@example.invalid',))
db.execute("DELETE FROM twofactor WHERE user_uuid IN (SELECT uuid FROM users WHERE email = ?)", ('roxy-passkey-e2e@example.invalid',))
db.execute("DELETE FROM devices WHERE user_uuid IN (SELECT uuid FROM users WHERE email = ?)", ('roxy-passkey-e2e@example.invalid',))
db.execute("DELETE FROM users WHERE email = ?", ('roxy-passkey-e2e@example.invalid',))
user_id = str(uuid.uuid4())
device_id = str(uuid.uuid4())
security_stamp = str(uuid.uuid4())
now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
email = 'roxy-passkey-e2e@example.invalid'
defaults = {
    'uuid': user_id, 'enabled': 1, 'created_at': now, 'updated_at': now,
    'verified_at': now, 'name': 'Roxy Passkey Test', 'email': email,
    'password_hash': os.urandom(32), 'salt': os.urandom(64), 'password_iterations': 100000,
    'akey': '2.test-key', 'private_key': '2.test-private', 'public_key': 'test-public',
    'security_stamp': security_stamp, 'equivalent_domains': '[]', 'excluded_globals': '[]',
    'client_kdf_type': 0, 'client_kdf_iter': 600000, 'login_verify_count': 0,
}
columns = db.execute('pragma table_info(users)').fetchall()
for _, name, typ, notnull, default, _ in columns:
    if name not in defaults and notnull and default is None:
        defaults[name] = 0 if typ.upper() in {'INTEGER', 'BOOLEAN', 'BIGINT'} else ''
keys = list(defaults)
db.execute('insert into users (' + ','.join(keys) + ') values (' + ','.join('?' for _ in keys) + ')', [defaults[k] for k in keys])
db.execute('insert into devices (uuid,created_at,updated_at,user_uuid,name,atype,refresh_token) values (?,?,?,?,?,?,?)', (device_id, now, now, user_id, 'Roxy Passkey E2E', 2, 'test-refresh'))
otp = base64.urlsafe_b64encode(os.urandom(30)).decode().rstrip('=')
db.execute('insert into twofactor (uuid,user_uuid,atype,enabled,data,last_used) values (?,?,2000,1,?,0)', (str(uuid.uuid4()), user_id, json.dumps({'token': otp, 'token_sent': int(time.time()), 'attempts': 0})))
db.commit()
claims = {
    'nbf': int(time.time()) - 2, 'exp': int(time.time()) + 1800,
    'iss': 'http://localhost:18111|login', 'sub': user_id,
    'premium': True, 'name': 'Roxy Passkey Test', 'email': email, 'email_verified': True,
    'sstamp': security_stamp, 'device': device_id, 'devicetype': '2',
    'client_id': 'browser', 'scope': ['api','offline_access'], 'amr': ['Application'],
}
def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode()
unsigned = '.'.join([encode(json.dumps({'alg':'RS256','typ':'JWT'},separators=(',',':')).encode()), encode(json.dumps(claims,separators=(',',':')).encode())])
key = serialization.load_pem_private_key(root.joinpath('rsa_key.pem').read_bytes(), password=None)
token = unsigned + '.' + encode(key.sign(unsigned.encode(),padding.PKCS1v15(),hashes.SHA256()))
json.dump({'accessToken': token, 'userId': user_id, 'deviceId': device_id, 'otp': otp},sys.stdout)
