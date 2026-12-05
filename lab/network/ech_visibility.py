"""Local TLS privacy experiment with OpenSSL's ECH client/server and the guard's ClientHello parser."""
import argparse
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import threading
import time

from mitmproxy.proxy.layers.tls import parse_client_hello

ROOT = Path(__file__).resolve().parent
OUTER = 'relay.guard-lab.test'
ORIGINS = ('one.guard-lab.test', 'two.guard-lab.test')


def call(args, **kwargs):
    return subprocess.run(['openssl', *args], capture_output=True, timeout=15, check=True, **kwargs)


def choose_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_listen(port, proc):
    until = time.monotonic() + 5
    while time.monotonic() < until and proc.poll() is None:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('local TLS fixture did not start')


def capture_hello(listener, server_port, result):
    try:
        listener.settimeout(6)
        with listener:
            client, _ = listener.accept()
        with client, socket.create_connection(('127.0.0.1', server_port), timeout=6) as server:
            client.settimeout(6)
            data = bytearray()
            hello = None
            while hello is None and len(data) < 262144:
                chunk = client.recv(16384)
                if not chunk:
                    raise RuntimeError('unexpected end before fixture hello')
                data.extend(chunk)
                hello = parse_client_hello(bytes(data))
            if hello is None:
                raise RuntimeError('fixture hello exceeded limit')
            result['visible_sni'] = hello.sni
            result['ech_extension'] = any(kind == 0xfe0d for kind, _ in hello.extensions)
            server.sendall(data)
            # Forward encrypted bytes to the single fixed loopback server; do not
            # inspect or retain the application stream.
            peers = {client: server, server: client}
            active = set(peers)
            deadline = time.monotonic() + 10
            while active and time.monotonic() < deadline:
                ready, _, _ = select.select(list(active), [], [], 1)
                for endpoint in ready:
                    chunk = endpoint.recv(65536)
                    if chunk:
                        peers[endpoint].sendall(chunk)
                    else:
                        active.remove(endpoint)
                        try:
                            peers[endpoint].shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
    except (OSError, RuntimeError, ValueError) as error:
        result['error'] = str(error)


def handshake(port, cert, origin, ech=None):
    listener = socket.create_server(('127.0.0.1', 0), family=socket.AF_INET)
    local = listener.getsockname()[1]
    result = {}
    thread = threading.Thread(target=capture_hello, args=(listener, port, result), daemon=True)
    thread.start()
    args = ['s_client', '-connect', f'127.0.0.1:{local}', '-servername', origin, '-verify_hostname', origin,
            '-CAfile', str(cert), '-verify_return_error', '-tls1_3', '-ign_eof']
    if ech:
        args += ['-ech_config_list', ech]
    request = f'GET / HTTP/1.0\r\nHost: {origin}\r\n\r\n'.encode()
    proc = subprocess.run(['openssl', *args], input=request, capture_output=True, timeout=15)
    thread.join(timeout=11)
    if thread.is_alive() or 'error' in result:
        raise RuntimeError(f'fixture visibility observation failed: {result.get("error", "timeout")}')
    text = (proc.stdout + proc.stderr).decode(errors='replace')
    # Only extract public success indicators. s_client's ordinary session dump
    # may contain key material and is never printed or written to disk.
    result['verified'] = proc.returncode == 0 and 'Verify return code: 0 (ok)' in text
    result['response'] = 'HTTP/1.0 200 ok' in text
    # Inspect exact ECH status wording without disclosing a PEM/key/session dump.
    result['ech_accepted'] = 'ECH: success: 1' in text
    result['inner_confirmed'] = f'ECH success: outer sni: {OUTER}, inner sni: {origin}' in text
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qualify-ech", required=True, action="store_true",
                        help="Run only fixed synthetic TLS origins on loopback using an ECH-capable OpenSSL.")
    parser.parse_args()
    version = call(["version"]).stdout.decode().strip()
    print(version)
    seen = {False: set(), True: set()}
    with tempfile.TemporaryDirectory(prefix='ech-visibility-', dir=ROOT) as tmp:
        directory = Path(tmp)
        key, cert, ech = [directory / x for x in ('tls.key', 'tls.pem', 'ech.pem')]
        call(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
              '-subj', f'/CN={ORIGINS[0]}', '-addext', 'subjectAltName=' + ','.join('DNS:'+host for host in (*ORIGINS, OUTER)),
              '-keyout', str(key), '-out', str(cert)])
        call(['ech', '-public_name', OUTER, '-ech_version', '0xfe0d', '-out', str(ech)])
        key.chmod(0o600)
        ech.chmod(0o600)
        # ECHCONFIG's payload is the public ECHConfigList; never log the private PEM.
        match = re.search(r'-----BEGIN ECHCONFIG-----\s*(.*?)\s*-----END ECHCONFIG-----', ech.read_text(), re.S)
        if not match:
            raise RuntimeError("OpenSSL did not produce the public ECHConfigList")
        config = ''.join(match.group(1).split())
        port = choose_port()
        proc = subprocess.Popen(['openssl', 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(cert), '-key', str(key),
                                 '-ech_key', str(ech), '-tls1_3', '-www'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                stdin=subprocess.DEVNULL)
        try:
            wait_listen(port, proc)
            for origin in ORIGINS:
                for use_ech in (False, True):
                    result = handshake(port, cert, origin, config if use_ech else None)
                    expected_name = OUTER if use_ech else origin
                    if not (result['verified'] and result['response'] and result['visible_sni'] == expected_name
                            and result['ech_extension'] == use_ech and result['ech_accepted'] == use_ech
                            and (not use_ech or result['inner_confirmed'])):
                        raise RuntimeError(f'failed TLS fixture {origin} ECH={use_ech}: {result}')
                    seen[use_ech].add(result['visible_sni'])
                    print(f'{origin} ECH={use_ech} visible={result["visible_sni"]} certificate=verified HTTP=200')
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
    print(f'Plain TLS: {len(seen[False])}/2 distinct logical names. Accepted ECH: {len(seen[True])} shared outer name, 2/2 verified receivers.')


if __name__ == '__main__':
    main()
