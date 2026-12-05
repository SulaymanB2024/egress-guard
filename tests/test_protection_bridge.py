"""The native learning host reads only private state and a bounded local socket."""
import io
import json
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

from egress_guard import learning_host, native_host, protection_bridge as bridge


class ProtectionBridgeTests(unittest.TestCase):
    def setUp(self):
        directory = Path(__file__).resolve().parent.parent / '.cache'
        directory.mkdir(exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='pb-', dir=directory)
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.file = self.directory / 'protection-state.json'
        self.clock = lambda: (1010, 'boot', 'wake', 110, 10)
        self.record = {'schema': 1, 'state': 'FULL', 'boot_id': 'boot', 'wake_id': 'wake',
                       'observed_at': 1000, 'expires_at': 1120, 'observed_continuous_s': 100,
                       'expires_continuous_s': 220, 'sleep_offset_s': 10,
                       'requested': True, 'availability': 'online', 'reasons': [],
                       'layers': {layer: {'alive': True, 'ready': True, 'route_effective': True}
                                  for layer in ('dns', 'proxy')}}

    def write(self, value):
        self.file.write_text(json.dumps(value))
        self.file.chmod(0o600)

    def read(self):
        return bridge.protection_state(self.directory, clock=self.clock)

    def test_fresh_state_and_all_protection_states(self):
        for state in bridge.STATES:
            self.write({**self.record, 'state': state})
            self.assertEqual(self.read(), {'state': state, 'observed_at': 1000, 'expires_at': 1120})
        self.write(self.record)
        with patch.object(bridge, '_mac_state', return_value=self.directory), patch.object(bridge, '_mac_clock', self.clock):
            reply = learning_host.handle_request({'schema': 1, 'command': 'protection-state'})
        self.assertEqual(reply, {'schema': 1, 'ok': True, 'state': 'FULL', 'observed_at': 1000, 'expires_at': 1120})

    def test_invalid_stale_boot_wake_and_clock_records_are_unknown(self):
        self.assertEqual(self.read()['state'], 'UNKNOWN')
        for change in ({'schema': True}, {'state': 'BROKEN'}, {'expires_at': 1009}, {'observed_at': 1011},
                       {'expires_at': 1121}, {'boot_id': 'old'}, {'wake_id': 'old'},
                       {'observed_continuous_s': 111}, {'expires_continuous_s': 109},
                       {'sleep_offset_s': 10.2}, {'observed_continuous_s': 104}, {'observed_at': True},
                       {'requested': False}, {'availability': 'offline'}, {'layers': {}}, {'reasons': ['no-proof']}):
            self.write({**self.record, **change})
            self.assertEqual(self.read()['state'], 'UNKNOWN', change)
        self.file.write_text('{"schema":1,"schema":1}')
        self.assertEqual(self.read()['state'], 'UNKNOWN')

    def test_non_private_and_linked_state_is_unknown(self):
        self.write(self.record)
        self.file.chmod(0o644)
        self.assertEqual(self.read()['state'], 'UNKNOWN')
        self.file.chmod(0o600)
        self.directory.chmod(0o755)
        self.assertEqual(self.read()['state'], 'UNKNOWN')
        self.directory.chmod(0o700)
        other = self.directory / 'other.json'
        self.file.rename(other)
        self.file.symlink_to(other)
        self.assertEqual(self.read()['state'], 'UNKNOWN')

    def test_refusal_reason_is_native_owner_socket_only(self):
        requests = []
        path = self.directory / 'decision.sock'
        answer = {'schema': 1, 'ok': True, 'host': 'blocked.example', 'blocked': True,
                  'layer': 'proxy', 'source': 'tracker-feed', 'can_allow': True, 'allow_file': '~/guard/allow.txt'}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(path))
            path.chmod(0o600)
            server.listen(1)
            server.settimeout(3)

            def respond():
                with server.accept()[0] as conn:
                    with conn.makefile('rb') as pipe:
                        requests.append(json.loads(pipe.readline(513)))
                    conn.sendall(json.dumps(answer).encode() + b'\n')

            thread = threading.Thread(target=respond)
            thread.start()
            with patch.object(bridge, '_mac_state', return_value=self.directory):
                received = learning_host.handle_request({'schema': 1, 'command': 'refusal-reason', 'host': 'blocked.example'})
            thread.join(4)
            self.assertFalse(thread.is_alive())
        self.assertEqual(received, answer)
        self.assertEqual(requests, [{'schema': 1, 'command': 'refusal-reason', 'host': 'blocked.example'}])
        for host in (None, 'localhost', '127.0.0.1', 'https://blocked.example/', 'blocked.example:80', 'egress-guard.invalid'):
            with self.assertRaises(ValueError):
                bridge.refusal_reason(host, self.directory)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            bridge.refusal_reason('blocked.example', self.directory)

    def test_framed_protection_request_requires_registered_origin(self):
        self.write(self.record)
        env = {'EGRESS_GUARD_DATA': str(self.directory / 'registration'),
               'EGRESS_LEARN_DB': str(self.directory / 'learn/learn.sqlite3')}
        with patch.object(native_host.Path, 'home', return_value=self.directory), patch.dict(os.environ, env):
            origin = native_host.extension_origin('a' * 32)
            native_host.register('a' * 32, learning=True)
            body = json.dumps({'schema': 1, 'command': 'protection-state'}).encode()
            frame = struct.pack('=I', len(body)) + body
            incoming = io.BytesIO(frame)
            with self.assertRaises(ValueError):
                learning_host.serve(native_host.extension_origin('b' * 32), incoming=incoming, outgoing=io.BytesIO())
            self.assertEqual(incoming.tell(), 0)
            reply = io.BytesIO()
            with patch.object(bridge, '_mac_state', return_value=self.directory), patch.object(bridge, '_mac_clock', self.clock):
                self.assertEqual(learning_host.serve(origin, incoming=io.BytesIO(frame), outgoing=reply), 0)
            result = json.loads(reply.getvalue()[4:])
            self.assertEqual(result['state'], 'FULL')
            self.assertTrue(result['ok'])

    def test_new_native_commands_do_not_accept_paths_or_extra_fields(self):
        for request in ({'schema': 1, 'command': 'protection-state', 'path': '/tmp/other'},
                        {'schema': 1, 'command': 'refusal-reason', 'host': 'blocked.example', 'url': 'https://other.example/'},
                        {'schema': 1, 'command': 'refusal-reason', 'host': []}):
            self.assertFalse(learning_host.handle_request(request)['ok'])


if __name__ == '__main__':
    unittest.main()
