"""Integrated threaded CENRS peer. No third-party dependencies."""
import argparse
import json
import secrets
import shlex
import socket
import threading
from itertools import count
from pathlib import Path
from queue import Empty, Queue
from time import monotonic
from attachment import PeerServer, download, encode_name
from incident import (LOCATIONS, CATEGORIES, SEVERITIES, USER_STATUSES,
                      PUBLISHER_ROLES, encode_text, decode_text)

TIMEOUT = 5.0
REPLIES = {
    'REGISTER': {'REGISTERED', 'REGISTER-DENIED'},
    'DE-REGISTER': {'DE-REGISTERED'},
    'SUBSCRIBE': {'SUBSCRIBED', 'SUBSCRIPTION-DENIED'},
    'UNSUBSCRIBE': {'UNSUBSCRIBED', 'SUBSCRIPTION-DENIED'},
    'PUBLISH_ALERT': {'ALERT_ACCEPTED', 'ALERT_DENIED'},
    'UPDATE_ALERT': {'ALERT_UPDATED', 'UPDATE_DENIED'},
    'CLOSE_ALERT': {'ALERT_CLOSED', 'CLOSE_DENIED'},
    'STATUS_REPORT': {'STATUS_RECORDED', 'STATUS_REJECTED'},
    'ATTACH_REQ': {'ATTACH_INFO', 'ATTACH_DENIED'},
}
NOTIFICATIONS = {'ALERT', 'ALERT_UPDATE', 'ALL_CLEAR'}


class Client:
    def __init__(self, name, role, host, udp_port, tcp_port, peer_port,
                 local_udp_port=0, download_dir='downloads', drop_acks=0):
        self.name, self.role = name, role
        self.server = (host, udp_port)
        self.tcp_address = (host, tcp_port)
        self.download_dir = Path(download_dir)
        self.ids = count(secrets.randbits(48) + 1)
        self.id_lock = threading.Lock()
        self.send_lock = threading.Lock()
        self.pending = {}
        self.pending_lock = threading.Lock()
        self.state_lock = threading.RLock()
        self.sync_lock = threading.Lock()
        self.incidents = {}  # active, full or partial records
        self.versions = {}   # high-water mark, including closed incidents
        self.events = {}     # per-incident local receive sequence
        self.serial = 0
        self.drop_acks = drop_acks
        self.stopped = threading.Event()
        self.sync_needed = threading.Event()
        self.registered = False
        self.peer = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.bind(('0.0.0.0', local_udp_port))
            self.sock.connect(self.server)
            self.sock.settimeout(0.2)
            self.ip, self.udp_port = self.sock.getsockname()
            if role in PUBLISHER_ROLES:
                self.peer = PeerServer(peer_port)
                peer_port = self.peer.sock.getsockname()[1]
            self.peer_port = peer_port
        except Exception:
            self.sock.close()
            if self.peer:
                self.peer.close()
            raise
        self.receiver = threading.Thread(target=self.receive, daemon=True)
        self.worker = threading.Thread(target=self.sync_worker, daemon=True)
        self.receiver.start()
        self.worker.start()

    def rq(self):
        with self.id_lock:
            return str(next(self.ids))

    def send(self, message):
        data = message.encode('utf-8')
        if len(data) > 8192:
            raise ValueError('UDP control message exceeds 8192 bytes')
        with self.send_lock:
            print('Sending UDP:', message, flush=True)
            self.sock.send(data)

    def request(self, command, *fields):
        rq = self.rq()
        queue = Queue()
        with self.pending_lock:
            self.pending[rq] = queue
        try:
            self.send(' '.join((command, rq, *map(str, fields))))
            deadline = monotonic() + TIMEOUT
            while True:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise Empty
                parts = queue.get(timeout=remaining)
                if parts[0] in REPLIES[command] or parts[0] == 'ERROR':
                    return parts
        except Empty:
            raise TimeoutError(f'No reply to {command} {rq}; outcome may be unknown. Use sync/reconnect to check.') from None
        finally:
            with self.pending_lock:
                self.pending.pop(rq, None)

    def receive(self):
        while not self.stopped.is_set():
            try:
                message = self.sock.recv(65535).decode('utf-8')
            except TimeoutError:
                continue
            except UnicodeError:
                print('Invalid UDP encoding received', flush=True)
                continue
            except OSError as exc:
                if not self.stopped.is_set():
                    print('UDP receive failure:', exc, flush=True)
                    self.stopped.wait(0.2)
                continue
            parts = message.split()
            if not parts:
                continue
            try:
                if parts[0] in NOTIFICATIONS:
                    self.notification(parts)
                else:
                    print('Received UDP:', message, flush=True)
                    if len(parts) >= 2:
                        with self.pending_lock:
                            queue = self.pending.get(parts[1])
                            if queue is not None:
                                queue.put(parts)
            except (ValueError, IndexError, OSError) as exc:
                print('Invalid notification or ACK failure:', exc, flush=True)

    def notification(self, parts):
        command, rq, iid, version_text = parts[:4]
        version = int(version_text)
        if version < 1:
            raise ValueError('Invalid version')
        if command == 'ALERT' and len(parts) == 10:
            category, location, severity, title, desc, attachment = parts[4:]
            if category not in CATEGORIES or location not in LOCATIONS or severity not in SEVERITIES:
                raise ValueError('Invalid ALERT fields')
            record = dict(incident_id=iid, version=version, category=category, location=location,
                          severity=severity, title=decode_text(title), description=decode_text(desc),
                          attachment=attachment, status='ACTIVE')
            ack = severity == 'CRITICAL'
        elif command == 'ALERT_UPDATE' and len(parts) == 7:
            severity, title, desc = parts[4:]
            if severity not in SEVERITIES:
                raise ValueError('Invalid severity')
            record = dict(incident_id=iid, version=version, severity=severity,
                          title=decode_text(title), description=decode_text(desc), status='ACTIVE')
            ack = severity == 'CRITICAL'
        elif command == 'ALL_CLEAR' and len(parts) == 5:
            record = dict(incident_id=iid, version=version, status='CLOSED', reason=decode_text(parts[4]))
            ack = True
        else:
            raise ValueError('Malformed notification')
        with self.state_lock:
            old_version = self.versions.get(iid, 0)
            if version > old_version:
                self.serial += 1
                self.events[iid] = self.serial
                self.versions[iid] = version
                if command == 'ALL_CLEAR':
                    self.incidents.pop(iid, None)
                else:
                    old = self.incidents.get(iid, {}) if command == 'ALERT_UPDATE' else {}
                    self.incidents[iid] = {**old, **record}
                    if command == 'ALERT_UPDATE' and 'category' not in old:
                        self.sync_needed.set()
                print(f'Received UDP: {" ".join(parts)}', flush=True)
                print('Incident state:', json.dumps(record, ensure_ascii=False), flush=True)
            else:
                print(f'Duplicate/stale UDP {command} {iid} v{version} (RQ {rq}); not processed again', flush=True)
        if ack:
            if self.drop_acks > 0:
                self.drop_acks -= 1
                print(f'Simulated ACK loss: {iid} v{version}', flush=True)
            else:
                self.send(f'ALERT_ACK {rq} {iid} {version} {self.name}')

    def register(self):
        response = self.request('REGISTER', self.name, self.role, self.ip, self.udp_port, self.peer_port)
        self.require(response, 'REGISTERED')
        self.registered = True
        print(f'Registered {self.name} UDP {self.ip}:{self.udp_port}, peer TCP {self.peer_port}', flush=True)
        return response

    @staticmethod
    def require(response, expected):
        if response[0] != expected:
            raise ValueError(' '.join(response))
        return response

    def subscribe(self, location, category, remove=False):
        command = 'UNSUBSCRIBE' if remove else 'SUBSCRIBE'
        return self.require(self.request(command, location, category), 'UNSUBSCRIBED' if remove else 'SUBSCRIBED')

    def publish(self, category, location, severity, title, description, path=None):
        filename = 'NONE'
        if path is not None:
            path = Path(path).resolve(strict=True)
            if not path.is_file() or not self.peer:
                raise ValueError('Publisher must offer a regular local file')
            filename = encode_name(path.name)
        response = self.require(self.request('PUBLISH_ALERT', category, location, severity,
                                             encode_text(title), encode_text(description), filename), 'ALERT_ACCEPTED')
        iid = response[2]
        if path is not None:
            self.peer.offer(iid, path)
        return iid

    def update(self, iid, severity, title, description):
        return self.require(self.request('UPDATE_ALERT', iid, severity, encode_text(title),
                                         encode_text(description)), 'ALERT_UPDATED')

    def close_incident(self, iid, reason):
        result = self.require(self.request('CLOSE_ALERT', iid, encode_text(reason)), 'ALERT_CLOSED')
        if self.peer:
            self.peer.withdraw(iid)
        return result

    def report(self, iid, status):
        return self.require(self.request('STATUS_REPORT', iid, self.name, status), 'STATUS_RECORDED')

    def get_attachment(self, iid, filename):
        if filename is None:
            with self.state_lock:
                filename = self.incidents.get(iid, {}).get('attachment')
            if not filename or filename == 'NONE':
                raise ValueError('No known attachment; sync or provide the filename')
        else:
            filename = encode_name(filename)
        reply = self.require(self.request('ATTACH_REQ', iid, filename), 'ATTACH_INFO')
        if len(reply) != 7 or reply[2] != iid or reply[6] != filename:
            raise ValueError('Invalid ATTACH_INFO response')
        endpoint = (reply[4], int(reply[5]))
        return download(endpoint, self.rq(), self.name, iid, filename, self.download_dir / iid)

    def sync(self):
        """Fetch an authoritative subscription-filtered snapshot. Preserve newer UDP events."""
        with self.sync_lock:
            with self.state_lock:
                baseline = self.serial
            rq = self.rq()
            message = f'GET_ACTIVE_ALERTS {rq} {self.name}'
            print('Sending TCP:', message, flush=True)
            with socket.create_connection(self.tcp_address, timeout=TIMEOUT) as conn:
                conn.sendall((message + '\n').encode('utf-8'))
                with conn.makefile('rb') as stream:
                    def line():
                        raw = stream.readline(65537)
                        if not raw.endswith(b'\n') or len(raw) > 65536:
                            raise ValueError('Incomplete TCP synchronization record')
                        decoded = raw.decode('utf-8').strip()
                        print('Received TCP:', decoded, flush=True)
                        return decoded.split()
                    header = line()
                    if len(header) != 3 or header[:2] != ['ACTIVE_ALERTS', rq]:
                        raise ValueError('Synchronization denied: ' + ' '.join(header))
                    number = int(header[2])
                    if number < 0:
                        raise ValueError('Invalid record count')
                    snapshot = {}
                    for _ in range(number):
                        iid, version, category, location, severity, status, title, desc, att = line()
                        if (iid in snapshot or int(version) < 1 or status != 'ACTIVE' or
                                category not in CATEGORIES or location not in LOCATIONS or severity not in SEVERITIES):
                            raise ValueError('Invalid incident record')
                        snapshot[iid] = dict(incident_id=iid, version=int(version), category=category,
                                             location=location, severity=severity, status=status,
                                             title=decode_text(title), description=decode_text(desc), attachment=att)
            with self.state_lock:
                for iid in list(self.incidents):
                    if iid not in snapshot and self.events.get(iid, 0) <= baseline:
                        del self.incidents[iid]
                for iid, record in snapshot.items():
                    version = record['version']
                    latest = self.versions.get(iid, 0)
                    if version >= latest:
                        self.incidents[iid] = record
                        self.versions[iid] = version
                    elif iid in self.incidents and 'category' not in self.incidents[iid]:
                        # A newer partial update arrived during synchronization. Fill static metadata.
                        self.incidents[iid] = {**record, **self.incidents[iid]}
                return {iid: i.copy() for iid, i in self.incidents.items()}

    def sync_worker(self):
        while not self.stopped.is_set():
            if self.sync_needed.wait(0.2):
                self.sync_needed.clear()
                if self.registered and not self.stopped.is_set():
                    try:
                        self.sync()
                    except (OSError, ValueError) as exc:
                        print('Background synchronization failed:', exc, flush=True)

    def shutdown(self, deregister=True):
        try:
            if deregister and self.registered:
                self.require(self.request('DE-REGISTER', self.name), 'DE-REGISTERED')
        except (OSError, ValueError) as exc:
            print('De-registration failed:', exc, flush=True)
        finally:
            self.registered = False
            self.stopped.set()
            self.sync_needed.set()
            self.sock.close()
            self.receiver.join()
            self.worker.join()
            if self.peer:
                self.peer.close()


HELP = '''Commands (quote text and paths containing spaces):
  subscribe LOCATION CATEGORY
  unsubscribe LOCATION CATEGORY
  publish CATEGORY LOCATION SEVERITY "TITLE" "DESCRIPTION" [FILE_PATH]
  update INCIDENT_ID SEVERITY "TITLE" "DESCRIPTION"
  close INCIDENT_ID "REASON"
  status INCIDENT_ID SAFE|NEED_HELP|LEFT_AREA
  download INCIDENT_ID [FILE_NAME]
  offer INCIDENT_ID FILE_PATH   (restore a locally hosted attachment after peer restart)
  sync                         (recover active incidents)
  reconnect                    (repeat registration at the same endpoint and sync)
  list                         (show local active incident state)
  quit                         (de-register)
  disconnect                   (leave registration/subscriptions for later resume)
  help'''


def main():
    parser = argparse.ArgumentParser(description='CENRS peer')
    parser.add_argument('name')
    parser.add_argument('--role', choices=('SUBSCRIBER', 'PUBLISHER', 'BOTH'), default='SUBSCRIBER')
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--udp-port', type=int, default=5000)
    parser.add_argument('--tcp-port', type=int, default=6000)
    parser.add_argument('--peer-port', type=int, required=True)
    parser.add_argument('--local-udp-port', type=int, default=0)
    parser.add_argument('--downloads', default='downloads')
    parser.add_argument('--drop-acks', type=int, default=0)
    args = parser.parse_args()
    if not (all(1 <= p <= 65535 for p in (args.udp_port, args.tcp_port, args.peer_port)) and
            0 <= args.local_udp_port <= 65535 and args.drop_acks >= 0):
        parser.error('Invalid port or drop-acks value')
    client = None
    deregister = True
    try:
        client = Client(args.name, args.role, args.host, args.udp_port, args.tcp_port,
                        args.peer_port, args.local_udp_port, args.downloads, args.drop_acks)
        client.register()
        try:
            client.sync()
        except (OSError, ValueError) as exc:
            print('Initial synchronization failed:', exc)
        print(HELP)
        while True:
            try:
                # Keep Windows backslashes literal (use double quotes around paths).
                lexer = shlex.shlex(input('> '), posix=True)
                lexer.whitespace_split = True
                lexer.commenters = ''
                lexer.escape = ''
                p = list(lexer)
                if not p:
                    continue
                cmd, a = p[0].lower(), p[1:]
                if cmd in ('quit', 'disconnect') and not a:
                    deregister = cmd == 'quit'
                    break
                if cmd in ('subscribe', 'unsubscribe') and len(a) == 2:
                    client.subscribe(a[0].upper(), a[1].upper(), cmd == 'unsubscribe')
                    client.sync()
                elif cmd == 'publish' and len(a) in (5, 6):
                    print('Published:', client.publish(*[s.upper() for s in a[:3]], *a[3:5],
                                                       None if len(a) == 5 or a[5] == 'NONE' else a[5]))
                elif cmd == 'update' and len(a) == 4:
                    client.update(a[0], a[1].upper(), a[2], a[3])
                elif cmd == 'close' and len(a) == 2:
                    client.close_incident(*a)
                elif cmd == 'status' and len(a) == 2:
                    client.report(a[0], a[1].upper())
                elif cmd == 'download' and len(a) in (1, 2):
                    print('Saved:', client.get_attachment(a[0], a[1] if len(a) == 2 else None))
                elif cmd == 'offer' and len(a) == 2 and client.peer:
                    client.peer.offer(*a)
                    print('Attachment offered locally')
                elif cmd == 'sync' and not a:
                    client.sync()
                elif cmd == 'reconnect' and not a:
                    client.register()
                    client.sync()
                elif cmd == 'list' and not a:
                    with client.state_lock:
                        print(json.dumps(list(client.incidents.values()), indent=2, ensure_ascii=False))
                elif cmd == 'help' and not a:
                    print(HELP)
                else:
                    print('Invalid command; type help')
            except (OSError, ValueError) as exc:
                print('Request failed:', exc)
    except (KeyboardInterrupt, EOFError):
        print('\nExiting')
    except (OSError, ValueError) as exc:
        parser.exit(1, f'Client error: {exc}\n')
    finally:
        if client:
            client.shutdown(deregister)


if __name__ == '__main__':
    main()
