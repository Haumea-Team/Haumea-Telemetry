# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for haumea_telemetry.py on localhost: validation, the ping upsert, crash
grouping, the cross-version issue key and regressions, retention, the
dashboard's auth and escaping, no IP addresses stored, and the Discord
alerts (batched, with a 429 honoured) against a fake webhook.

    python3 -m unittest tools/telemetry/test_telemetry_server.py
"""
import base64
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import haumea_telemetry  # noqa: E402
import symbols  # noqa: E402

FORWARDED_IP = '203.0.113.77'


def free_port():
	with socket.socket() as s:
		s.bind(('127.0.0.1', 0))
		return s.getsockname()[1]


class FakeWebhook(http.server.BaseHTTPRequestHandler):
	posts = []
	files = []	# (filename, bytes) of each post's attachment
	issues = []	# (Authorization, JSON) of each issue opened through the fake GitHub API
	busy = 0	# answer 429 this many times first

	def log_message(self, *a):
		pass

	@staticmethod
	def payload(content_type, body):
		"""The message, as Discord reads it: the JSON body, or a multipart post's payload_json
		part (an alert with the crash's details attached as a file)."""
		if not content_type.startswith('multipart/form-data'):
			return json.loads(body)
		boundary = content_type.split('boundary=', 1)[1].encode()
		for part in body.split(b'--' + boundary):
			head, _, data = part.partition(b'\r\n\r\n')
			if b'name="payload_json"' in head:
				return json.loads(data.rstrip(b'\r\n'))
		raise ValueError('no payload_json part')

	@staticmethod
	def attachment(content_type, body):
		if not content_type.startswith('multipart/form-data'):
			return None
		boundary = content_type.split('boundary=', 1)[1].encode()
		for part in body.split(b'--' + boundary):
			head, _, data = part.partition(b'\r\n\r\n')
			m = re.search(rb'name="files\[0\]"; filename="([^"]*)"', head)
			if m:
				return m[1].decode(), data[:-2]
		return None

	def do_GET(self):	# GitHub's releases
		assets = lambda **n: [{'name': k.replace('_', '-'), 'download_count': v} for k, v in n.items()]
		data = json.dumps([
			{'tag_name': 'v1.1.0.2-production', 'assets': assets(Setup=31, Portable=12, haumea_symbols=500)},
			{'tag_name': 'v1.1.1.9-production', 'assets': assets(Setup=100, SHA256SUMS=700)},
			{'tag_name': 'v9.9.9.9-beta', 'draft': True, 'assets': assets(Setup=900)}]).encode()
		self.send_response(200)
		self.send_header('Content-Length', str(len(data)))
		self.end_headers()
		self.wfile.write(data)

	def do_POST(self):
		body = self.rfile.read(int(self.headers['Content-Length']))
		if self.path.startswith('/github/repos/'):
			FakeWebhook.issues.append((self.headers.get('Authorization'), self.path, json.loads(body)))
			data = json.dumps({'html_url': f'https://github.com/x/issues/{len(FakeWebhook.issues)}'}).encode()
			self.send_response(201)
			self.send_header('Content-Length', str(len(data)))
			self.end_headers()
			self.wfile.write(data)
			return
		if FakeWebhook.busy > 0:
			FakeWebhook.busy -= 1
			data = b'{"retry_after": 0.2}'
			self.send_response(429)
			self.send_header('Content-Length', str(len(data)))
			self.end_headers()
			self.wfile.write(data)
			return
		FakeWebhook.posts.append(FakeWebhook.payload(self.headers.get('Content-Type', ''), body))
		FakeWebhook.files.append(FakeWebhook.attachment(self.headers.get('Content-Type', ''), body))
		self.send_response(204)
		self.end_headers()


# The build-id the fake release's BUILD_IDS.txt lists for linux-amd64.
BUILD_ID = '0123456789abcdef0123456789abcdef01234567'


def report(version='1.0.0.10', frames=None, kind='crash', rid=None, channel='production', **extra):
	frames = frames or [{'module': 'haumea', 'offset': '0x1a2b3c', 'symbol': ''},
	                    {'module': 'libc.so.6', 'offset': '0x2a1f0', 'symbol': ''},
	                    {'module': 'haumea', 'offset': '0x10'}]
	frames = [dict({'symbol': ''}, **f) for f in frames]
	r = {'schema': 1, 'id': rid or os.urandom(16).hex(), 'kind': kind, 'created': '2026-10-21T19:40:00Z',
	     'version': version, 'commit': 'abc1234', 'channel': channel, 'os': 'linux',
	     'os_version': 'Ubuntu 24.04', 'arch': 'x86_64', 'gl_renderer': 'llvmpipe', 'gl_version': '4.5',
	     'build_id': BUILD_ID, 'frames': frames, 'log': ['started', 'opened <WORKSPACE>/gamemodes/map.pwn'],
	     'context': {'mode': 'map', 'window': 'Object Info'}}
	if kind == 'crash':
		r['crash'] = {'signal': 'SIGSEGV', 'address': '0x0'}
		reason = 'SIGSEGV'
	else:
		r['error'] = {'message': 'could not open <GTA>/models/gta3.img', 'where': 'cdimage.cpp:120', 'count': 2}
		reason = 'cdimage.cpp:120'
	own = [f for f in frames if f['module'] in ('haumea', 'haumea.exe')][:5]
	r['signature'] = hashlib.sha1((kind + '\n' + reason + '\n' +
	                               ''.join(f"{f['module']}+{f['offset']}\n" for f in own)).encode()).hexdigest()
	r.update(extra)
	return r


class ServerTests(unittest.TestCase):
	@classmethod
	def setUpClass(cls):
		cls.tmp = Path(tempfile.mkdtemp(prefix='haumea-telemetry-'))
		cls.hook = http.server.ThreadingHTTPServer(('127.0.0.1', 0), FakeWebhook)
		threading.Thread(target=cls.hook.serve_forever, daemon=True).start()
		cls.symbols_dir = cls.tmp / 'symbols'
		cls.functions = cls.make_symbols()
		port = free_port()
		config = dict(haumea_telemetry.DEFAULTS, HAUMEA_LISTEN=f'127.0.0.1:{port}', HAUMEA_DB=str(cls.tmp / 'db.sqlite'),
		              HAUMEA_DASH_PASSWORD='s3cret', HAUMEA_SYMBOLS_DIR=str(cls.symbols_dir),
		              HAUMEA_FETCH_SYMBOLS='0', HAUMEA_RATE_PINGS='1000', HAUMEA_RATE_REPORTS='1000',
		              DISCORD_WEBHOOK_URL=f'http://127.0.0.1:{cls.hook.server_address[1]}/api/webhooks/1/x',
		              HAUMEA_ALERT_SPIKE='5', HAUMEA_ALERT_EVERY='3600', HAUMEA_RATE_PREFABS='1000',
		              HAUMEA_PREFABS_TOKEN='github_pat_test', HAUMEA_PREFABS_PER_DAY='6',
		              HAUMEA_GITHUB_API=f'http://127.0.0.1:{cls.hook.server_address[1]}/github')
		cls.httpd, cls.service, cls.stop = haumea_telemetry.serve(config)
		threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
		cls.base = f'http://127.0.0.1:{port}'

	@classmethod
	def tearDownClass(cls):
		cls.stop.set()
		cls.httpd.shutdown()
		cls.hook.shutdown()
		shutil.rmtree(cls.tmp, ignore_errors=True)

	@classmethod
	def make_symbols(cls):
		"""A tiny PIE built with -g stands in for haumea.debug: two
		functions whose offsets the reports use."""
		if not shutil.which('cc') or not shutil.which('addr2line') or not shutil.which('nm'):
			return None
		src = cls.tmp / 'fake.c'
		src.write_text('int crash_here(int *p) { return *p; }\nint caller(void) { return crash_here(0); }\n'
		               'int main(void) { return caller(); }\n')
		exe = cls.tmp / 'haumea.debug'
		subprocess.run(['cc', '-g', '-O0', '-fPIE', '-pie', str(src), '-o', str(exe)], check=True)
		syms = {l.split()[2]: l.split()[0] for l in subprocess.run(['nm', str(exe)], capture_output=True,
		        text=True).stdout.splitlines() if len(l.split()) == 3}
		ids = f'linux-amd64 {BUILD_ID}\nwindows-gl3 {"A" * 33}\n'
		for version in ('1.0.0.20', '1.0.0.21', '1.0.0.22'):
			folder = cls.symbols_dir / version / 'linux-amd64'
			folder.mkdir(parents=True)
			shutil.copy(exe, folder / 'haumea.debug')
			(folder.parent / 'BUILD_IDS.txt').write_text(ids)
		# The same symbols without BUILD_IDS.txt: nothing says whose they are.
		folder = cls.symbols_dir / '1.0.0.23' / 'linux-amd64'
		folder.mkdir(parents=True)
		shutil.copy(exe, folder / 'haumea.debug')
		with zipfile.ZipFile(cls.tmp / 'haumea-symbols-1.0.0.20.zip', 'w') as z:
			z.write(exe, 'linux-amd64/haumea.debug')
			z.writestr('BUILD_IDS.txt', ids)
		return {name: '0x' + syms[name].lstrip('0') for name in ('crash_here', 'caller')}

	def post(self, path, body, content_type='application/json', headers=None):
		data = body if isinstance(body, bytes) else json.dumps(body).encode()
		req = urllib.request.Request(self.base + path, data=data, method='POST',
		                             headers=dict({'Content-Type': content_type, 'X-Forwarded-For': FORWARDED_IP},
		                                          **(headers or {})))
		try:
			with urllib.request.urlopen(req) as r:
				return r.status, r.read()
		except urllib.error.HTTPError as e:
			return e.code, e.read()

	def get(self, path, auth=True):
		headers = {'Authorization': 'Basic ' + base64.b64encode(b'admin:s3cret').decode()} if auth else {}
		try:
			with urllib.request.urlopen(urllib.request.Request(self.base + path, headers=headers)) as r:
				return r.status, r.read().decode()
		except urllib.error.HTTPError as e:
			return e.code, e.read().decode()

	def db(self, sql, args=()):
		return self.service.store.q(sql, args)

	# ---- pings ----

	def test_ping_upsert(self):
		uid = os.urandom(16).hex()
		ping = {'uid': uid, 'version': '1.0.0.57', 'channel': 'production', 'os': 'linux'}
		self.assertEqual(self.post('/haumea/telemetry/ping', ping)[0], 204)
		self.assertEqual(self.post('/haumea/telemetry/ping', dict(ping, version='1.0.0.58', os='windows'))[0], 204)
		rows = self.db('SELECT version, os FROM installs WHERE uid = ?', (uid,))
		self.assertEqual(rows, [('1.0.0.58', 'windows')])
		self.assertEqual(self.db('SELECT COUNT(*) FROM active_days WHERE uid = ?', (uid,))[0][0], 1)

	def test_bad_pings(self):
		good = {'uid': 'a' * 32, 'version': '1.0.0.57', 'channel': 'beta', 'os': 'macos'}
		for bad in (dict(good, uid='A' * 32), dict(good, uid='a' * 31), dict(good, channel='master'),
		            dict(good, os='solaris'), dict(good, version='1.0.0'), dict(good, extra='x'),
		            {'uid': 'a' * 32}, ['not', 'an', 'object']):
			code, body = self.post('/haumea/telemetry/ping', bad)
			self.assertEqual(code, 400, bad)
			self.assertNotIn(b'master', body)	# never echoed
		self.assertEqual(self.post('/haumea/telemetry/ping', b'{"uid": "' + b'a' * 2000 + b'"}')[0], 413)
		self.assertEqual(self.post('/haumea/telemetry/ping', good, content_type='text/plain')[0], 415)
		self.assertEqual(self.post('/haumea/telemetry/ping', b'{nope')[0], 400)

	def test_rate_limit_in_memory(self):
		old = self.service.config['HAUMEA_RATE_PINGS']
		self.service.config['HAUMEA_RATE_PINGS'] = '3'
		try:
			ping = {'uid': 'b' * 32, 'version': '1.0.0.57', 'channel': 'production', 'os': 'linux'}
			codes = [self.post('/haumea/telemetry/ping', ping, headers={'X-Forwarded-For': '198.51.100.9'})[0]
			         for _ in range(5)]
			self.assertEqual(codes[:3], [204] * 3)
			self.assertEqual(codes[3:], [429] * 2)
		finally:
			self.service.config['HAUMEA_RATE_PINGS'] = old

	def test_no_ip_addresses_stored(self):
		self.post('/haumea/telemetry/ping', {'uid': 'c' * 32, 'version': '1.0.0.57', 'channel': 'dev', 'os': 'linux'})
		self.post('/haumea/reports', report())
		self.service.store.q('PRAGMA wal_checkpoint(FULL)')
		blob = b''.join(p.read_bytes() for p in self.tmp.glob('db.sqlite*'))
		for ip in (FORWARDED_IP, '198.51.100.9', '127.0.0.1'):
			self.assertNotIn(ip.encode(), blob)

	# ---- reports ----

	def test_grouping(self):
		frames = [{'module': 'haumea', 'offset': '0xdead00'}, {'module': 'haumea', 'offset': '0xbeef'}]
		a, b = report(frames=frames), report(frames=frames)
		self.assertEqual(self.post('/haumea/reports', a)[0], 204)
		self.assertEqual(self.post('/haumea/reports', b)[0], 204)
		self.assertEqual(self.post('/haumea/reports', a)[0], 204)	# a resend counts once
		rows = self.db('SELECT count FROM crash_groups WHERE signature = ? AND version = ?',
		               (a['signature'], a['version']))
		self.assertEqual(rows, [(2,)])
		# The same crash in another version is another group (offsets differ per build).
		self.post('/haumea/reports', report(version='1.0.0.11', frames=frames))
		self.assertEqual(self.db('SELECT COUNT(*) FROM crash_groups WHERE signature = ?', (a['signature'],))[0][0], 2)
		# Errors group by where they happened.
		e = report(kind='error', frames=[{'module': 'haumea', 'offset': '0x55'}])
		self.assertEqual(self.post('/haumea/reports', e)[0], 204)

	def test_bad_reports(self):
		r = report()
		cases = [dict(r, signature='0' * 40), dict(r, schema=2), dict(r, kind='hang'), dict(r, frames=[]),
		         dict(r, frames=[{'module': 'haumea', 'offset': 'x'}] * 2), dict(r, version='1.0'),
		         dict(r, log=['x'] * 201), dict(r, crash={'signal': 'SIGKILL'}), dict(r, uid='nope')]
		for bad in cases:
			self.assertEqual(self.post('/haumea/reports', bad)[0], 400)
		big = dict(r, log=['x' * 300] * 200, id=os.urandom(16).hex())
		big['frames'] = big['frames'] * 21
		self.assertEqual(self.post('/haumea/reports', json.dumps(big).encode() + b' ' * 300000)[0], 413)

	def test_fields_are_capped(self):
		r = report(gl_renderer='G' * 5000)
		self.assertEqual(self.post('/haumea/reports', r)[0], 204)
		self.assertEqual(self.db('SELECT LENGTH(gl_renderer) FROM reports WHERE id = ?', (r['id'],))[0][0], 200)

	# ---- dashboard ----

	def test_dashboard_auth_and_escaping(self):
		self.assertEqual(self.get('/dashboard', auth=False)[0], 401)
		req = urllib.request.Request(self.base + '/dashboard',
		                             headers={'Authorization': 'Basic ' + base64.b64encode(b'admin:wrong').decode()})
		with self.assertRaises(urllib.error.HTTPError) as caught:
			urllib.request.urlopen(req)
		self.assertEqual(caught.exception.code, 401)
		evil = report(kind='error', frames=[{'module': 'haumea', 'offset': '0x77'}])
		evil['error']['message'] = '<script>alert(1)</script>'
		self.assertEqual(self.post('/haumea/reports', evil)[0], 204)
		code, page = self.get('/dashboard')
		self.assertEqual(code, 200)
		self.assertNotIn('<script>alert(1)</script>', page)
		self.assertIn('&lt;script&gt;', page)
		gid = self.db('SELECT group_id FROM reports WHERE id = ?', (evil['id'],))[0][0]
		code, page = self.get(f'/dashboard/group/{gid}')
		self.assertEqual(code, 200)
		self.assertNotIn('<script>alert(1)</script>', page)
		code, page = self.get(f"/dashboard/report/{evil['id']}")
		self.assertEqual(code, 200)
		self.assertIn('Object Info', page)
		self.assertEqual(self.get('/dashboard/report/../../etc/passwd')[0], 404)

	def test_public_stats_has_totals_only(self):
		r = report(version='1.0.0.31', gl_renderer='Secret GPU 9000')
		self.assertEqual(self.post('/haumea/reports', r)[0], 204)
		self.post('/haumea/telemetry/ping', {'uid': 'f' * 32, 'version': '1.0.0.31', 'channel': 'beta', 'os': 'linux'})
		code, page = self.get('/stats?days=7', auth=False)
		self.assertEqual(code, 200)
		self.assertIn('What a ping sends', page)
		self.assertIn('1.0.0.31', page)	# a version's report count
		for private in ('Secret GPU 9000', r['id'], 'f' * 32, 'SIGSEGV in', '/dashboard/'):
			self.assertNotIn(private, page)

	def test_downloads_per_release(self):
		self.assertTrue(self.service.fetch_downloads())
		kept = json.loads(self.db("SELECT value FROM state WHERE key = 'downloads'")[0][0])['releases']
		self.assertEqual(kept, [['1.1.1.9', 100], ['1.1.0.2', 43]])
		self.assertIn('Downloads per release', self.get('/stats', auth=False)[1])
		self.assertIn('Downloads per release', self.get('/dashboard')[1])

	def test_reports_from_installs_that_are_not_counted(self):
		day = '2020-02-02'
		for extra in ({}, {}, {'uid': 'a' * 32}):
			r = report(version='1.0.0.32', **extra)
			self.assertEqual(self.post('/haumea/reports', r)[0], 204)
			self.db('UPDATE reports SET received = ? WHERE id = ?', (day + 'T10:00:00Z', r['id']))
		self.assertEqual(haumea_telemetry.dashboard.uncounted_reports(
			self.service, day + 'T00:00:00Z', '2020-02-03T00:00:00Z'), (3, 2))
		self.post('/haumea/reports', report(version='1.0.0.32'))
		for path in ('/stats', '/dashboard'):
			self.assertIn('came from installs that are not counted', self.get(path)[1])

	def test_daily_summary_says_what_it_counts(self):
		r = report(version='1.0.0.33')
		self.post('/haumea/reports', r)
		yesterday = (haumea_telemetry.now() - haumea_telemetry.dt.timedelta(days=1)).strftime('%Y-%m-%dT12:00:00Z')
		self.db('UPDATE reports SET received = ? WHERE id = ?', (yesterday, r['id']))
		self.assertTrue(self.service.alerter.daily_summary())
		embed = FakeWebhook.posts[-1]['embeds'][0]
		fields = {f['name']: f['value'] for f in embed['fields']}
		self.assertIn('Used that day: 0', fields['Opted-in installs'])
		self.assertIn('From installs not counted: 1', fields['Reports'])
		self.assertIn('real number is higher', embed['footer']['text'])

	def test_memory_use(self):
		r = report(version='1.0.0.34', memory_mb={'used': 850, 'peak': 1200, 'total': 8192, 'available': 512, 'x': 'y'})
		self.assertEqual(self.post('/haumea/reports', r)[0], 204)
		page = self.get(f"/dashboard/report/{r['id']}")[1]
		self.assertIn('Haumea 850 MB (peak 1,200 MB), 512 of 8,192 MB free', page)
		kept = json.loads(self.db('SELECT body FROM reports WHERE id = ?', (r['id'],))[0][0])
		self.assertEqual(set(kept['memory_mb']), {'used', 'peak', 'total', 'available'})
		for bad in ('lots', {'used': -1}, {'used': '5'}, {'used': True}):
			self.assertEqual(self.post('/haumea/reports', report(memory_mb=bad))[0], 400)

	def test_privacy_page(self):
		code, page = self.get('/privacy', auth=False)
		self.assertEqual(code, 200)
		self.assertIn('IP addresses', page)

	# ---- retention ----

	def test_retention(self):
		old_day, old = '2020-01-01', '2020-01-01T00:00:00Z'
		self.db("INSERT INTO installs VALUES ('d' || hex(randomblob(15)), '1.0.0.1', 'production', 'linux', ?, ?)",
		        (old, old))
		self.db("INSERT INTO active_days VALUES (?, 'e' || hex(randomblob(15)), '1.0.0.1', 'production', 'linux')",
		        (old_day,))
		r = report()
		self.post('/haumea/reports', r)
		self.db('UPDATE reports SET received = ? WHERE id = ?', (old, r['id']))
		self.service.cleanup()
		self.assertEqual(self.db('SELECT COUNT(*) FROM installs WHERE last_seen = ?', (old,))[0][0], 0)
		self.assertEqual(self.db('SELECT COUNT(*) FROM active_days WHERE day = ?', (old_day,))[0][0], 0)
		self.assertEqual(self.db('SELECT COUNT(*) FROM reports WHERE id = ?', (r['id'],))[0][0], 0)

	# ---- alerts ----

	# ---- shared prefabs ----

	def wait_for(self, check, seconds=10):
		end = time.time() + seconds
		while time.time() < end:
			if check():
				return True
			time.sleep(0.05)
		return False

	def test_shared_prefab_becomes_an_issue_and_a_message(self):
		FakeWebhook.issues.clear()
		self.db('DELETE FROM prefabs')
		body = 'HAUMEA_PREFAB 4\ntags bench ```park```\n1280, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0\n'
		status, _ = self.post('/haumea/prefabs', {
			'name': 'Bench @everyone [x](https://evil)', 'place': 'park\nline two', 'tags': 'bench, park',
			'author': '  neu  ', 'version': '1.1.1.439', 'prefab': body})
		self.assertEqual(status, 202)
		self.assertTrue(self.wait_for(lambda: self.db('SELECT discord FROM prefabs')[0][0] == 1))
		auth, path, issue = FakeWebhook.issues[-1]
		self.assertEqual(auth, 'Bearer github_pat_test')
		self.assertEqual(path, '/github/repos/Haumea-Team/prefabs/issues')
		self.assertEqual(issue['labels'], ['prefab'])
		self.assertTrue(issue['title'].startswith('Prefab: Bench'))
		self.assertIn('**Where it fits:** park line two', issue['body'])
		self.assertIn('**Shared by:** neu', issue['body'])
		self.assertNotIn('@everyone', issue['body'])	# no mentions,
		self.assertNotIn('](https://', issue['body'])	# no links
		self.assertIn('````\n' + body.rstrip() + '\n````', issue['body'])	# a fence the file can't close
		post = next(p for p in reversed(FakeWebhook.posts) if p['embeds'][0]['title'].startswith('Prefab shared'))
		self.assertEqual(post['allowed_mentions'], {'parse': []})
		self.assertEqual(post['embeds'][0]['url'], 'https://github.com/x/issues/' + str(len(FakeWebhook.issues)))
		# Posts arrive on several threads: the file is found by its name.
		name, data = next(f for f in reversed(FakeWebhook.files) if f and f[0].startswith('Bench'))
		self.assertEqual(name, 'Bench everyone xhttpsevil.haumea')
		self.assertEqual(data.decode(), body)
		self.assertEqual(self.db('SELECT issue_url FROM prefabs')[0][0][:19], 'https://github.com/')

	def test_bad_prefabs(self):
		good = {'name': 'x', 'prefab': 'HAUMEA_PREFAB 4\n1280, 0, 0, 0, 0, 0, 0\n'}
		for bad in ({'name': '', 'prefab': good['prefab']}, {'name': 'x', 'prefab': 'not a prefab'},
		            dict(good, extra=1), dict(good, version='latest'),
		            dict(good, prefab='HAUMEA_PREFAB 4\n-1000, 0, 0, 0, 0, 0, 0\n'),
		            dict(good, prefab='HAUMEA_PREFAB 4\nmaterial 0 0 -1001 1 0x0 "x" "y"\n'),
		            dict(good, prefab='HAUMEA_PREFAB 4\n' + 'x' * (300 * 1024))):
			status, _ = self.post('/haumea/prefabs', bad)
			self.assertIn(status, (400, 413), bad.get('name'))

	def test_prefabs_a_day(self):
		self.db('DELETE FROM prefabs')
		good = {'name': 'x', 'prefab': 'HAUMEA_PREFAB 4\n1280, 0, 0, 0, 0, 0, 0\n'}
		codes = [self.post('/haumea/prefabs', good)[0] for _ in range(8)]
		self.assertEqual(codes, [202] * 6 + [503] * 2)
		self.wait_for(lambda: not self.db('SELECT 1 FROM prefabs WHERE discord = 0'))
		self.db('DELETE FROM prefabs')

	def test_alerts_batched_with_429(self):
		self.service.alerter.flush()
		FakeWebhook.posts.clear()
		frames = [{'module': 'haumea', 'offset': '0x4242'}]
		for _ in range(6):	# a new group, then a spike (limit 5)
			self.assertEqual(self.post('/haumea/reports', report(version='1.0.0.30', frames=frames))[0], 204)
		FakeWebhook.busy = 1
		self.assertTrue(self.service.alerter.flush())
		self.assertEqual(len(FakeWebhook.posts), 1)	# one message for the storm
		titles = [e['title'] for e in FakeWebhook.posts[0]['embeds']]
		self.assertTrue(any(t.startswith('New crash group') for t in titles), titles)
		self.assertTrue(any(t.startswith('Crash spike') for t in titles), titles)
		text = json.dumps(FakeWebhook.posts[0])
		self.assertNotIn('<WORKSPACE>', text)	# no log lines in Discord
		self.assertTrue(self.service.alerter.flush())	# nothing new: no message
		self.assertEqual(len(FakeWebhook.posts), 1)

	@unittest.skipUnless(shutil.which('cc') and shutil.which('addr2line'), 'needs cc and addr2line')
	def test_issue_key_and_regression(self):
		self.service.alerter.flush()
		FakeWebhook.posts.clear()
		f = self.functions
		frames = [{'module': 'haumea', 'offset': f['crash_here']}, {'module': 'haumea', 'offset': f['caller']}]
		first = report(version='1.0.0.20', frames=frames)
		self.post('/haumea/reports', first)
		self.service.linking.join()
		gid, key = self.db('SELECT id, issue_key FROM crash_groups WHERE version = ? AND signature = ?',
		                   ('1.0.0.20', first['signature']))[0]
		self.assertTrue(key)
		# Mark it fixed in 1.0.0.21 through the dashboard form.
		req = urllib.request.Request(self.base + f'/dashboard/group/{gid}/fixed', data=b'version=1.0.0.21',
		                             method='POST', headers={
		                                 'Authorization': 'Basic ' + base64.b64encode(b'admin:s3cret').decode(),
		                                 'Content-Type': 'application/x-www-form-urlencoded'})
		try:
			urllib.request.urlopen(req)
		except urllib.error.HTTPError as e:
			self.assertIn(e.code, (303, 200))
		self.assertEqual(self.db('SELECT fixed_in FROM crash_groups WHERE id = ?', (gid,))[0][0], '1.0.0.21')
		# The same functions crash again in 1.0.0.22: linked, and a regression.
		again = report(version='1.0.0.22', frames=frames)
		self.post('/haumea/reports', again)
		self.service.linking.join()
		later = self.db('SELECT issue_key FROM crash_groups WHERE version = ?', ('1.0.0.22',))[0][0]
		self.assertEqual(later, key)
		kinds = [k for (k,) in self.db("SELECT kind FROM alerts WHERE sent = 0")]
		self.assertIn('regression', kinds)
		self.service.alerter.flush()
		self.assertTrue(any(e['title'].startswith('Regression') for p in FakeWebhook.posts for e in p['embeds']))
		code, page = self.get(f'/dashboard/group/{gid}')
		self.assertIn('1.0.0.22', page)	# the same issue in another version

	@unittest.skipUnless(shutil.which('cc') and shutil.which('addr2line'), 'needs cc and addr2line')
	def test_names_only_for_the_release_binary(self):
		# Names come only for the binary BUILD_IDS.txt lists; another build
		# (a dev build, the companion's MinGW engine, no build_id, a zip
		# without the file) keeps its offsets rather than get wrong names.
		f = self.functions
		frames = [{'module': 'haumea', 'offset': f['crash_here']}, {'module': 'haumea', 'offset': f['caller']}]
		cache = self.service.symbols
		good = haumea_telemetry.validate_report(report(version='1.0.0.20', frames=frames))
		self.assertIn('crash_here', cache.symbolize(good)[0])
		self.assertEqual(cache.function_names(good)[:1], ['crash_here'])
		for other in (dict(build_id='f' * 40), dict(build_id=''), dict(os='windows')):
			r = haumea_telemetry.validate_report(report(version='1.0.0.20', frames=frames, **other))
			self.assertIsNone(cache.symbolize(r), other)
			self.assertEqual(cache.function_names(r), [], other)
		unlisted = haumea_telemetry.validate_report(report(version='1.0.0.23', frames=frames))
		self.assertIsNone(cache.symbolize(unlisted))

	@unittest.skipUnless(shutil.which('cc') and shutil.which('addr2line'), 'needs cc and addr2line')
	def test_symbolize_cli(self):
		f = self.functions
		r = report(version='1.0.0.20', frames=[{'module': 'haumea', 'offset': f['crash_here']},
		                                       {'module': 'libc.so.6', 'offset': '0x2a1f0'}])
		path = self.tmp / 'report.json'
		path.write_text(json.dumps(r))
		out = subprocess.run([sys.executable, str(HERE / 'symbolize.py'), str(path),
		                      str(self.tmp / 'haumea-symbols-1.0.0.20.zip')], capture_output=True, text=True)
		self.assertEqual(out.returncode, 0, out.stderr)
		self.assertIn('crash_here', out.stdout)
		self.assertIn('fake.c:1', out.stdout)
		# Another build's report is refused unless asked.
		path.write_text(json.dumps(dict(r, build_id='f' * 40)))
		args = [sys.executable, str(HERE / 'symbolize.py'), str(path), str(self.tmp / 'haumea-symbols-1.0.0.20.zip')]
		out = subprocess.run(args, capture_output=True, text=True)
		self.assertEqual(out.returncode, 1)
		self.assertIn('--any-build', out.stderr)
		out = subprocess.run(args + ['--any-build'], capture_output=True, text=True)
		self.assertEqual(out.returncode, 0, out.stderr)
		self.assertIn('crash_here', out.stdout)


# ---- Windows symbols -------------------------------------------------------------------

def pe_build_id(exe):
	"""The PE's CodeView GUID and age, as crashreports.cpp findBuildId writes them."""
	data = Path(exe).read_bytes()
	at = data.index(b'RSDS')
	d1, d2, d3 = struct.unpack_from('<IHH', data, at + 4)
	age, = struct.unpack_from('<I', data, at + 20)
	return '%08X%04X%04X%s%X' % (d1, d2, d3, data[at + 12:at + 20].hex().upper(), age)


WINDOWS_TOOLS = all(shutil.which(t) for t in ('clang', 'lld-link', 'llvm-symbolizer'))


@unittest.skipUnless(WINDOWS_TOOLS, 'needs clang, lld-link and llvm-symbolizer')
class WindowsSymbolsTests(unittest.TestCase):
	"""Two tiny Windows builds, linked with a PDB, stand in for haumea.exe
	and haumea-d3d9.exe; offsets are RVAs, as the editor reports them."""

	@classmethod
	def setUpClass(cls):
		cls.tmp = Path(tempfile.mkdtemp(prefix='haumea-telemetry-win-'))
		cls.ids, cls.rvas = {}, {}
		folder = cls.tmp / 'symbols' / '1.0.0.30'
		# The d3d9 build has a function more in front, so its RVAs differ.
		for platform, name, extra in (('windows-gl3', 'haumea', ''),
		                              ('windows-d3d9', 'haumea-d3d9', 'int d3d9_only(void) { return 9; }\n')):
			src = cls.tmp / f'{platform}.c'
			src.write_text(extra + 'int crash_here(int *p) { return *p; }\nint caller(void) { return crash_here(0); }\n'
			               'int mainCRTStartup(void) { return caller(); }\n')
			obj = cls.tmp / f'{platform}.obj'
			subprocess.run(['clang', '--target=x86_64-pc-windows-msvc', '-g', '-gcodeview', '-O0', '-c', str(src),
			                '-o', str(obj)], check=True)
			out = folder / platform
			out.mkdir(parents=True)
			# The build names both PDBs haumea.pdb; the zip names them after their exe.
			subprocess.run(['lld-link', '/debug', '/nodefaultlib', '/entry:mainCRTStartup', '/subsystem:console',
			                f'/out:{out / (name + ".exe")}', f'/pdb:{cls.tmp / platform}.pdb',
			                f'/map:{cls.tmp / platform}.map', str(obj)], check=True)
			shutil.move(f'{cls.tmp / platform}.pdb', out / f'{name}.pdb')
			cls.ids[platform] = pe_build_id(out / f'{name}.exe')
			mapped = (cls.tmp / f'{platform}.map').read_text()
			base = int(re.search(r'Preferred load address is ([0-9a-fA-F]+)', mapped).group(1), 16)
			cls.rvas[platform] = {m.group(1): hex(int(m.group(2), 16) - base) for m in
			                      re.finditer(r'^\s*\S+\s+(crash_here|caller)\s+([0-9a-fA-F]{16})', mapped, re.M)}
		(folder / 'BUILD_IDS.txt').write_text(''.join(f'{p} {i}\n' for p, i in cls.ids.items()))
		cls.cache = symbols.SymbolCache(cls.tmp / 'symbols', 'http://127.0.0.1:9/none', fetch=False)

	@classmethod
	def tearDownClass(cls):
		shutil.rmtree(cls.tmp, ignore_errors=True)

	def windows_report(self, platform, module):
		rva = self.rvas[platform]
		frames = [{'module': module, 'offset': rva['crash_here']}, {'module': 'kernel32.dll', 'offset': '0x17344'},
		          {'module': module, 'offset': rva['caller']}]
		return haumea_telemetry.validate_report(report(version='1.0.0.30', os='windows', os_version='10',
		                                               build_id=self.ids[platform], frames=frames))

	def test_gl3_and_d3d9_frames_get_names_through_the_exe(self):
		for platform, module in (('windows-gl3', 'haumea.exe'), ('windows-d3d9', 'haumea-d3d9.exe')):
			r = self.windows_report(platform, module)
			names = self.cache.symbolize(r)
			self.assertIn('crash_here', names[0], platform)
			self.assertIn(f'{platform}.c:', names[0], platform)
			self.assertEqual(names[1], '', platform)
			self.assertIn('caller', names[2], platform)
			self.assertTrue(self.cache.function_names(r)[0].startswith('crash_here'), platform)

	def test_another_windows_build_keeps_its_offsets(self):
		r = self.windows_report('windows-d3d9', 'haumea-d3d9.exe')
		r['build_id'] = 'B' * 33
		self.assertIsNone(self.cache.symbolize(r))
		self.assertEqual(self.cache.function_names(r), [])

	def test_a_zip_with_only_the_pdb(self):
		# Zips from before the exe went in: a stand-in exe reads the PDB.
		old = self.tmp / 'old'
		shutil.copytree(self.tmp / 'symbols' / '1.0.0.30', old)
		(old / 'windows-d3d9' / 'haumea-d3d9.exe').unlink()
		pairs = symbols.run_symbolizer(old / 'windows-d3d9' / 'haumea-d3d9.pdb', 'windows-d3d9',
		                               [self.rvas['windows-d3d9']['crash_here']])
		self.assertTrue(pairs[0][0].startswith('crash_here'), pairs)
		# A PDB llvm-symbolizer can't read leaves '??' (offsets), not an error.
		(old / 'windows-gl3' / 'haumea.exe').unlink()
		(old / 'windows-gl3' / 'haumea.pdb').write_bytes(b'not a pdb')
		self.assertEqual(symbols.run_symbolizer(old / 'windows-gl3' / 'haumea.pdb', 'windows-gl3', ['0x1000']),
		                 [('??', '??:0')])

	def test_symbolize_cli_names_d3d9_frames(self):
		r = self.windows_report('windows-d3d9', 'haumea-d3d9.exe')
		path = self.tmp / 'report-d3d9.json'
		path.write_text(json.dumps(r))
		args = [sys.executable, str(HERE / 'symbolize.py'), str(path), str(self.tmp / 'symbols' / '1.0.0.30')]
		out = subprocess.run(args, capture_output=True, text=True)
		self.assertEqual(out.returncode, 0, out.stderr)
		self.assertIn('crash_here', out.stdout)
		# --any-build picks the d3d9 symbols by the frames' module.
		path.write_text(json.dumps(dict(r, build_id='C' * 33)))
		out = subprocess.run(args + ['--any-build'], capture_output=True, text=True)
		self.assertEqual(out.returncode, 0, out.stderr)
		self.assertIn('crash_here', out.stdout)


# ---- Cloudflare Access ----------------------------------------------------------------

def _probable_prime(bits, rng):
	while True:
		n = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
		d, r = n - 1, 0
		while d % 2 == 0:
			d, r = d // 2, r + 1
		for _ in range(24):
			x = pow(rng.randrange(2, n - 2), d, n)
			if x in (1, n - 1):
				continue
			for _ in range(r - 1):
				x = pow(x, 2, n)
				if x == n - 1:
					break
			else:
				break
		else:
			return n


def rsa_key(bits=1024, seed=7):
	"""An RSA key for signing test tokens (no crypto library needed)."""
	import random
	rng = random.Random(seed)
	e = 65537
	while True:
		p, q = _probable_prime(bits // 2, rng), _probable_prime(bits // 2, rng)
		phi = (p - 1) * (q - 1)
		if p != q and phi % e:
			return p * q, e, pow(e, -1, phi)


def b64url(data):
	return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def token(key, claims, kid='k1', alg='RS256'):
	n, e, d = key
	head = b64url(json.dumps({'alg': alg, 'kid': kid}).encode())
	body = b64url(json.dumps(claims).encode())
	size = (n.bit_length() + 7) // 8
	digest = bytes.fromhex('3031300d060960864801650304020105000420') + \
		hashlib.sha256(f'{head}.{body}'.encode()).digest()
	em = b'\x00\x01' + b'\xff' * (size - len(digest) - 3) + b'\x00' + digest
	sig = pow(int.from_bytes(em, 'big'), d, n).to_bytes(size, 'big')
	return f'{head}.{body}.{b64url(sig)}'


class AccessTests(unittest.TestCase):
	TEAM, AUD = 'haumea-test', 'a' * 64

	@classmethod
	def setUpClass(cls):
		cls.tmp = Path(tempfile.mkdtemp(prefix='haumea-access-'))
		cls.key = rsa_key()
		n, e, _ = cls.key
		cls.jwks = {'keys': [{'kty': 'RSA', 'kid': 'k1', 'alg': 'RS256',
		                      'n': b64url(n.to_bytes((n.bit_length() + 7) // 8, 'big')),
		                      'e': b64url(e.to_bytes(3, 'big'))}]}
		port = free_port()
		config = dict(haumea_telemetry.DEFAULTS, HAUMEA_LISTEN=f'127.0.0.1:{port}', HAUMEA_DB=str(cls.tmp / 'db.sqlite'),
		              HAUMEA_DASH_PASSWORD='s3cret', HAUMEA_SYMBOLS_DIR=str(cls.tmp / 'symbols'),
		              HAUMEA_FETCH_SYMBOLS='0', HAUMEA_ACCESS_TEAM=cls.TEAM, HAUMEA_ACCESS_AUD=cls.AUD)
		cls.httpd, cls.service, cls.stop = haumea_telemetry.serve(config)
		cls.service.access.fetch = lambda: cls.jwks	# never Cloudflare's real keys
		threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
		cls.base = f'http://127.0.0.1:{port}'

	@classmethod
	def tearDownClass(cls):
		cls.stop.set()
		cls.httpd.shutdown()
		shutil.rmtree(cls.tmp, ignore_errors=True)

	def claims(self, **change):
		t = int(time.time())
		return dict({'iss': f'https://{self.TEAM}.cloudflareaccess.com', 'aud': [self.AUD], 'email': 'dev@example.com',
		             'iat': t - 5, 'nbf': t - 5, 'exp': t + 600}, **change)

	def get(self, path, headers=None):
		try:
			with urllib.request.urlopen(urllib.request.Request(self.base + path, headers=headers or {})) as r:
				return r.status, r.read().decode()
		except urllib.error.HTTPError as e:
			return e.code, e.read().decode()

	def test_a_signed_request_gets_in(self):
		code, page = self.get('/dashboard', {'Cf-Access-Jwt-Assertion': token(self.key, self.claims())})
		self.assertEqual(code, 200)
		self.assertIn('dev@example.com', page)
		self.assertIn('Opted-in installs per day', page)
		# The browser's cookie works as well as Cloudflare's header.
		code, _ = self.get('/dashboard?days=7&show=all', {'Cookie': 'CF_Authorization=' + token(self.key, self.claims())})
		self.assertEqual(code, 200)

	def test_everything_else_is_refused(self):
		good = token(self.key, self.claims())
		head, body, sig = good.split('.')
		forged = rsa_key(seed=8)
		refused = {
			'no token': {},
			'the password': {'Authorization': 'Basic ' + base64.b64encode(b'admin:s3cret').decode()},
			'another key': {'Cf-Access-Jwt-Assertion': token(forged, self.claims())},
			'changed claims': {'Cf-Access-Jwt-Assertion': '.'.join(
				(head, b64url(json.dumps(self.claims(email='evil@example.com')).encode()), sig))},
			'wrong audience': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(aud=['b' * 64]))},
			'wrong team': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(iss='https://other.cloudflareaccess.com'))},
			'expired': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(exp=int(time.time()) - 3600))},
			'not yet valid': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(nbf=int(time.time()) + 3600))},
			'unknown key': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(), kid='k2')},
			'alg none': {'Cf-Access-Jwt-Assertion': token(self.key, self.claims(), alg='none')},
			'garbage': {'Cf-Access-Jwt-Assertion': 'a.b.c'},
		}
		for what, headers in refused.items():
			self.assertEqual(self.get('/dashboard', headers)[0], 403, what)
		# The public routes need no login.
		self.assertEqual(self.get('/privacy')[0], 200)

	def test_team_names(self):
		for team in ('itsneufox', 'itsneufox.cloudflareaccess.com', 'https://itsneufox.cloudflareaccess.com/'):
			self.assertEqual(haumea_telemetry.access.team_issuer(team), 'https://itsneufox.cloudflareaccess.com')


if __name__ == '__main__':
	unittest.main()
