"""Central UDP control service (sections 2.1–2.9 A)."""
import ipaddress
import logging
import socket
import threading
from alert_manager import AlertManager
from attachment import discover
from incident import LOCATIONS, CATEGORIES, PUBLISHER_ROLES, SUBSCRIBER_ROLES
from protocol import register_success, register_denied, subscribed, subscription_denied, request_number

log = logging.getLogger('cenrs.udp')


class UDPServer:
    def __init__(self, host, port, database, ack_timeout=2.0):
        self.db = database
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.2)
        self.address = self.sock.getsockname()
        self.stopped = threading.Event()
        self.alerts = AlertManager(database, self.send, ack_timeout=ack_timeout)

    def send(self, message, address):
        log.info('SEND %s:%s %s', *address, message)
        self.sock.sendto(message.encode('utf-8'), address)

    def start(self):
        log.info('UDP listening on %s', self.address)
        while not self.stopped.is_set():
            try:
                data, address = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                if self.stopped.is_set():
                    break
                raise
            try:
                message = data.decode('utf-8')
                log.info('RECV %s:%s %s', *address, message)
                self.process(message, address)
            except UnicodeError:
                self.send('ERROR 0 Invalid_UTF8', address)
            except OSError:
                if not self.stopped.is_set():
                    log.exception('UDP I/O failure')

    def process(self, message, address):
        parts = message.split()
        rq = parts[1] if len(parts) > 1 and request_number(parts[1]) else '0'
        try:
            if len(message.encode('utf-8')) > 8192:
                reply = f'ERROR {rq} Message_Too_Long'
            else:
                reply = self.dispatch(parts, address)
        except Exception:
            log.exception('Control request failed')
            reply = f'ERROR {rq} Internal_Server_Error'
        if reply:
            self.send(reply, address)
        return reply

    def dispatch(self, parts, address):
        if not parts:
            return 'ERROR 0 Malformed_Request'
        command = parts[0]
        if len(parts) < 2 or not request_number(parts[1]):
            return 'ERROR 0 Invalid_Request_Number'
        rq = parts[1]
        if command in AlertManager.COMMANDS:
            return self.alerts.handle(' '.join(parts), address, lambda response: self.send(response, address))
        if command == 'ATTACH_REQ':
            return discover(self.db, parts, address)
        if command == 'REGISTER':
            return self.register(parts, address)
        with self.db.lock:
            sender = next(((name, user) for name, user in self.db.users.items()
                           if (user['ip'], user['udp_port']) == address), None)
            if command == 'DE-REGISTER':
                if len(parts) != 3:
                    return f'ERROR {rq} Malformed_Request'
                if parts[2] not in self.db.users:
                    return None  # Section 2.1: unknown user is ignored.
                if not sender or sender[0] != parts[2]:
                    return f'ERROR {rq} Sender_Mismatch'
                self.db.remove_user(parts[2])
                return f'DE-REGISTERED {rq}'  # explicit confirmation, documented extension
            if command in ('SUBSCRIBE', 'UNSUBSCRIBE'):
                if len(parts) != 4:
                    return subscription_denied(rq, 'Malformed_Request')
                if not sender:
                    return subscription_denied(rq, 'Not_Registered')
                name, user = sender
                if user['role'] not in SUBSCRIBER_ROLES:
                    return subscription_denied(rq, 'Unauthorized_Role')
                location, category = parts[2:]
                if location not in LOCATIONS:
                    return subscription_denied(rq, 'Invalid_Location')
                if category not in CATEGORIES:
                    return subscription_denied(rq, 'Invalid_Category')
                if command == 'SUBSCRIBE':
                    self.db.add_subscription(name, location, category)
                    return subscribed(rq)
                self.db.remove_subscription(name, location, category)
                return f'UNSUBSCRIBED {rq}'
        return f'ERROR {rq} Unknown_Command'

    def register(self, parts, address):
        rq = parts[1]
        if len(parts) != 7:
            return register_denied(rq, 'Malformed_Request')
        _, _, name, role, ip, udp, tcp = parts
        if role not in set(PUBLISHER_ROLES + SUBSCRIBER_ROLES):
            return register_denied(rq, 'Invalid_Role')
        try:
            if not name or len(name) > 64 or not all(c.isalnum() or c in '_.-' for c in name):
                return register_denied(rq, 'Invalid_Name')
            ip = str(ipaddress.IPv4Address(ip))
            udp, tcp = int(udp), int(tcp)
            if not (1 <= udp <= 65535 and 1 <= tcp <= 65535):
                raise ValueError
        except ValueError:
            return register_denied(rq, 'Invalid_Endpoint')
        if (ip, udp) != address:
            return register_denied(rq, 'Endpoint_Mismatch')
        with self.db.lock:
            existing = self.db.users.get(name)
            profile = dict(role=role, ip=ip, udp_port=udp, tcp_port=tcp)
            if existing is not None:
                # Same identity and endpoint may resume after a server restart.
                if existing == profile:
                    return register_success(rq)
                return register_denied(rq, 'Name_Already_Exists')
            if any((u['ip'], u['udp_port']) == address for u in self.db.users.values()):
                return register_denied(rq, 'Endpoint_Already_Registered')
            if role in PUBLISHER_ROLES and any(u['role'] in PUBLISHER_ROLES and
                    (u['ip'], u['tcp_port']) == (ip, tcp) for u in self.db.users.values()):
                return register_denied(rq, 'Peer_TCP_Endpoint_In_Use')
            self.db.add_user(name, role, ip, udp, tcp)
            return register_success(rq)

    def stop(self):
        self.stopped.set()

    def close(self):
        self.stop()
        self.alerts.shutdown()
        self.sock.close()
