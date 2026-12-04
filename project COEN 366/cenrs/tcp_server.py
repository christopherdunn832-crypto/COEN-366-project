"""Central TCP service: active-alert synchronization only (section 2.10)."""
import logging
import socket
import threading
from protocol import request_number

log = logging.getLogger('cenrs.tcp')


class TCPServer:
    def __init__(self, host, port, database, alerts):
        self.db = database
        self.alerts = alerts
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind((host, port))
        self.server.listen(32)
        self.server.settimeout(0.2)
        self.address = self.server.getsockname()
        self.stopped = threading.Event()
        self.workers = set()
        self.lock = threading.Lock()
    
    #MAIN EXECUTION LOOP OF TCP SERVER
   
    def start(self):
        log.info('TCP listening on %s', self.address)
        while not self.stopped.is_set():
            try:
                client, addr = self.server.accept()  #ACCEPT INCOMING CONNECTIONS
            except TimeoutError:
                continue
            except OSError:
                if self.stopped.is_set():
                    break
                raise
            worker = threading.Thread(target=self.handle_client, args=(client, addr), daemon=True)
            with self.lock:
                self.workers.add(worker)
            worker.start()

    def handle_client(self, client, addr):
        rq = '0'
        try:
            with client:
                client.settimeout(5)
                try:
                    with client.makefile('rb') as stream:
                        raw = stream.readline(8193)
                        if not raw.endswith(b'\n') or len(raw) > 8192:
                            raise ValueError('Invalid_Header')
                        message = raw.decode('utf-8').strip()
                    log.info('RECV %s %s', addr, message)
                    parts = message.split()
                    if len(parts) > 1 and request_number(parts[1]):
                        rq = parts[1]
                    if len(parts) != 3 or parts[0] != 'GET_ACTIVE_ALERTS' or not request_number(parts[1]):
                        response = f'ERROR {rq} Malformed_Request\n'
                    else:
                        name = parts[2]
                        with self.db.lock:
                            user = self.db.users.get(name)
                        if not user:
                            response = f'ERROR {rq} Not_Registered\n'
                        elif user['ip'] != addr[0]:
                            response = f'ERROR {rq} Sender_Mismatch\n'
                        else:
                            response = self.alerts.active_alerts_response(rq, name)
                except (ValueError, UnicodeError, OSError):
                    response = f'ERROR {rq} Invalid_Header\n'
                log.info('SEND %s %s', addr, response.rstrip())
                client.sendall(response.encode('utf-8'))
        except OSError as exc:
            log.warning('TCP connection failed: %s', exc)
        finally:
            with self.lock:
                self.workers.discard(threading.current_thread())

    def close(self):
        self.stopped.set()
        self.server.close()
