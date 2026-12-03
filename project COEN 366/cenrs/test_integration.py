"""End-to-end tests using the production client/server and real loopback sockets."""
import concurrent.futures
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from attachment import download, send_line
from client import Client
from server import EmergencyServer


def wait_until(predicate, timeout=4):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.02)
    raise AssertionError('Timed out waiting for state change')


class IntegratedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.server = EmergencyServer('127.0.0.1', 0, 0, self.root / 'db', .25)
        self.server.start()
        self.udp = self.server.udp.address[1]
        self.tcp = self.server.tcp.address[1]
        self.clients = []

    def tearDown(self):
        for c in reversed(self.clients):
            if not c.stopped.is_set():
                c.shutdown()
        self.server.close()
        self.temp.cleanup()

    def peer(self, name, role='SUBSCRIBER', drop=0, local_port=0, peer_port=0):
        if role == 'SUBSCRIBER' and not peer_port:
            peer_port = 65000  # subscribers need not listen on this port
        c = Client(name, role, '127.0.0.1', self.udp, self.tcp, peer_port,
                   local_port, self.root / name, drop)
        self.clients.append(c)
        c.register()
        return c

    def raw(self, sock, message, expected):
        sock.sendto(message.encode(), ('127.0.0.1', self.udp))
        actual = sock.recv(65535).decode()
        self.assertTrue(actual.startswith(expected), actual)
        return actual

    def test_01_registration_subscription_validation(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(('127.0.0.1', 0))
            sock.settimeout(1)
            port = sock.getsockname()[1]
            self.raw(sock, 'SUBSCRIBE 1 HALL FIRE', 'SUBSCRIPTION-DENIED 1 Not_Registered')
            self.raw(sock, f'REGISTER 2 Alice ADMIN 127.0.0.1 {port} 65000', 'REGISTER-DENIED 2 Invalid_Role')
            self.raw(sock, 'REGISTER 3 Alice', 'REGISTER-DENIED 3 Malformed_Request')
            self.raw(sock, f'REGISTER 4 Alice SUBSCRIBER 127.0.0.1 {port} 65000', 'REGISTERED 4 [HALL,')
            self.raw(sock, 'SUBSCRIBE 5 HALL FLOOD', 'SUBSCRIPTION-DENIED 5 Invalid_Category')
            self.raw(sock, 'SUBSCRIBE 6 HALL FIRE', 'SUBSCRIBED 6')
            self.raw(sock, 'SUBSCRIBE 7 HALL FIRE', 'SUBSCRIBED 7')
            self.assertEqual(len(self.server.db.subscriptions['Alice']), 1)
            self.raw(sock, 'UNSUBSCRIBE 8 HALL FIRE', 'UNSUBSCRIBED 8')
            self.raw(sock, 'PUBLISH_ALERT 9 FIRE HALL INFO Title Desc NONE', 'ALERT_DENIED 9 Unauthorized_Role')
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                other.bind(('127.0.0.1', 0)); other.settimeout(1)
                self.raw(other, f'REGISTER 10 Alice SUBSCRIBER 127.0.0.1 {other.getsockname()[1]} 65000', 'REGISTER-DENIED 10 Name_Already_Exists')
                self.raw(other, 'DE-REGISTER 11 Alice', 'ERROR 11 Sender_Mismatch')
            self.raw(sock, 'DE-REGISTER 12 Alice', 'DE-REGISTERED 12')
            sock.settimeout(.15)
            sock.sendto(b'DE-REGISTER 13 Alice', ('127.0.0.1', self.udp))
            with self.assertRaises(TimeoutError): sock.recv(100)
        with socket.create_connection(('127.0.0.1', self.tcp), timeout=2) as conn:
            # Deliberately split the TCP request across writes.
            conn.sendall(b'GET_ACT'); conn.sendall(b'IVE_ALERTS 14 Alice\n')
            self.assertEqual(conn.makefile('rb').readline(), b'ERROR 14 Not_Registered\n')

    def test_02_incident_lifecycle_ack_loss_status_and_matching(self):
        pub = self.peer('Pub', 'PUBLISHER')
        alice = self.peer('Alice', drop=1)
        bob = self.peer('Bob', drop=99)
        carol = self.peer('Carol', 'BOTH')
        alice.subscribe('HALL', 'FIRE'); bob.subscribe('ALL', 'FIRE'); carol.subscribe('EV', 'ALL')
        with self.assertRaisesRegex(ValueError, 'Unauthorized_Role'): pub.subscribe('ALL', 'ALL')
        with self.assertRaisesRegex(ValueError, 'Invalid_Category'): pub.publish('FLOOD','HALL','INFO','T','D')
        iid = pub.publish('FIRE','HALL','CRITICAL','Fire _ Alarm %','Evacuate café\nnow')
        wait_until(lambda: self.server.db.incidents[iid]['deliveries'].get('1',{}).get('Alice') == 'CONFIRMED')
        wait_until(lambda: self.server.db.incidents[iid]['deliveries']['1'].get('Bob') == 'UNCONFIRMED')
        self.assertEqual(alice.incidents[iid]['title'], 'Fire _ Alarm %')
        self.assertEqual(alice.incidents[iid]['description'], 'Evacuate café\nnow')
        self.assertNotIn(iid, carol.incidents)
        self.assertEqual(alice.versions[iid], 1)
        with self.assertRaisesRegex(ValueError, 'Not_Incident_Publisher'): carol.update(iid,'INFO','T','D')
        alice.report(iid,'SAFE'); alice.report(iid,'NEED_HELP')
        self.assertEqual(self.server.db.status_reports[iid]['Alice']['status'],'NEED_HELP')
        with self.assertRaisesRegex(ValueError, 'Unauthorized_Role'): pub.report(iid,'SAFE')
        # Unsubscribe Bob; ALL_CLEAR must still go to prior recipients.
        bob.subscribe('ALL','FIRE',remove=True)
        pub.update(iid,'WARNING','Contained','Stay outside')
        wait_until(lambda: alice.versions.get(iid)==2)
        self.assertEqual(alice.incidents[iid]['severity'],'WARNING')
        self.assertEqual(bob.versions[iid],1)
        pub.close_incident(iid,'Resolved')
        wait_until(lambda: alice.versions.get(iid)==3 and bob.versions.get(iid)==3)
        wait_until(lambda: self.server.db.incidents[iid]['deliveries']['3'].get('Alice')=='CONFIRMED')
        self.assertNotIn(iid,alice.incidents)
        with self.assertRaisesRegex(ValueError,'Incident_Closed'): alice.report(iid,'SAFE')
        with self.assertRaisesRegex(ValueError,'Incident_Closed'): pub.update(iid,'INFO','T','D')
        self.assertEqual(alice.sync(),{})

    def test_03_concurrent_direct_attachments(self):
        pub = self.peer('Pub','PUBLISHER'); a = self.peer('Alice'); b = self.peer('Bob')
        a.subscribe('ALL','ALL'); b.subscribe('HALL','FIRE')
        source = self.root / 'evacuation map_é.pdf'; payload = os.urandom(256000); source.write_bytes(payload)
        iid = pub.publish('FIRE','HALL','INFO','Map','Read this',source)
        wait_until(lambda: iid in a.incidents and iid in b.incidents)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            paths = list(pool.map(lambda c: c.get_attachment(iid,None),[a,b]))
        for p in paths: self.assertEqual(p.read_bytes(),payload)
        with self.assertRaisesRegex(ValueError,'Attachment_Mismatch'): a.get_attachment(iid,'wrong.pdf')
        source.unlink()
        with self.assertRaisesRegex(ValueError,'File_Unavailable'): a.get_attachment(iid,None)
        pub.shutdown(deregister=False)
        with self.assertRaises(OSError): a.get_attachment(iid,None)
        self.assertNotIn(payload[:32], self.server.db.path.read_bytes())

    def test_04_sync_and_restart_persistence(self):
        pub = self.peer('Pub','PUBLISHER'); a = self.peer('Alice'); a.subscribe('HALL','FIRE')
        first = pub.publish('FIRE','HALL','INFO','First','Text'); other = pub.publish('WEATHER','EV','INFO','Other','Text')
        a.report(first,'SAFE')
        pub.update(first,'WARNING','Updated','New info')
        late = self.peer('Late'); late.subscribe('HALL','FIRE')
        self.assertEqual(set(late.sync()),{first})
        self.assertEqual(late.incidents[first]['version'],2)
        self.assertNotIn(other,late.incidents)
        # Temporarily disconnected client misses ALL_CLEAR.
        local, peer_port = a.udp_port, a.peer_port
        a.shutdown(deregister=False)
        pub.close_incident(first,'Resolved')
        self.server.close()
        self.server = EmergencyServer('127.0.0.1',self.udp,self.tcp,self.root/'db',.25)
        self.server.start()
        resumed = self.peer('Alice',local_port=local,peer_port=peer_port)
        self.assertEqual(resumed.sync(),{})
        self.assertEqual(self.server.db.status_reports[first]['Alice']['status'],'SAFE')
        self.assertEqual(self.server.db.incidents[first]['status'],'CLOSED')
        self.assertEqual(self.server.db.incidents[first]['version'],3)
        new = pub.publish('FIRE','HALL','INFO','After restart','New')
        self.assertNotIn(new,{first,other})
        self.assertEqual(set(resumed.sync()),{new})

    def test_05_wrong_ack_and_late_update_recovery(self):
        pub=self.peer('Pub','PUBLISHER'); a=self.peer('Alice',drop=99); b=self.peer('Bob')
        a.subscribe('HALL','FIRE')
        iid=pub.publish('FIRE','HALL','CRITICAL','Alert','Text')
        wait_until(lambda: bool(self.server.udp.alerts.pending))
        with self.server.udp.alerts.lock:
            pending=next(iter(self.server.udp.alerts.pending.values()))
        b.send(f'ALERT_ACK {pending.rq} {iid} 1 Alice')
        wait_until(lambda: self.server.db.incidents[iid]['deliveries']['1'].get('Alice')=='UNCONFIRMED')
        b.subscribe('HALL','FIRE')  # no initial ALERT received
        pub.update(iid,'CRITICAL','New','Details')
        wait_until(lambda: b.incidents.get(iid,{}).get('category')=='FIRE')
        wait_until(lambda: self.server.db.incidents[iid]['deliveries']['2'].get('Bob')=='CONFIRMED')
        self.assertEqual(b.incidents[iid]['version'],2)

    def test_06_file_corruption_and_truncation(self):
        for payload, claimed_size, expected_crc, reason in [(b'abc',3,'00000000','Checksum_Mismatch'),(b'abc',5,'00000000','Incomplete_Transfer')]:
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0)); listener.listen()
                received=[]
                def fake():
                    with listener.accept()[0] as conn:
                        conn.settimeout(2)
                        with conn.makefile('rb') as stream:
                            stream.readline()
                            send_line(conn,f'ATTACH_DATA 1 INC001 test.bin {claimed_size} {expected_crc}')
                            conn.sendall(payload)
                            conn.shutdown(socket.SHUT_WR)
                            received.append(stream.readline().decode())
                worker=threading.Thread(target=fake); worker.start()
                with self.assertRaisesRegex(ValueError,reason):
                    download(listener.getsockname(),'1','Alice','INC001','test.bin',self.root/'bad')
                worker.join(3)
                self.assertTrue(received and received[0].startswith('ATTACH_ERROR'))
                self.assertEqual(list((self.root/'bad').iterdir()),[])


class ProcessRecoveryTest(unittest.TestCase):
    def test_07_abrupt_server_process_kill_and_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u, socket.socket() as t:
                u.bind(('127.0.0.1', 0)); t.bind(('127.0.0.1', 0))
                udp, tcp = u.getsockname()[1], t.getsockname()[1]
            cmd = [sys.executable, '-u', str(Path(__file__).with_name('server.py')),
                   '--host', '127.0.0.1', '--udp-port', str(udp), '--tcp-port', str(tcp),
                   '--data-dir', str(root / 'db'), '--ack-timeout', '20']
            process = None
            clients = []
            def start():
                process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise AssertionError('server.py exited during startup')
                    try:
                        with socket.create_connection(('127.0.0.1',tcp),timeout=.2):
                            return process
                    except OSError:
                        time.sleep(.05)
                process.kill(); process.wait()
                raise AssertionError('Server failed to start')
            try:
                process = start()
                pub = Client('Pub','PUBLISHER','127.0.0.1',udp,tcp,0,download_dir=root/'pub'); clients.append(pub)
                a = Client('Alice','SUBSCRIBER','127.0.0.1',udp,tcp,65000,download_dir=root/'a',drop_acks=99); clients.append(a)
                pub.register(); a.register(); a.subscribe('HALL','FIRE')
                attachment = root / 'map.pdf'; attachment.write_bytes(b'map payload')
                iid = pub.publish('FIRE','HALL','CRITICAL','Fire','Leave',attachment)
                wait_until(lambda: iid in a.incidents)
                a.report(iid,'LEFT_AREA')
                process.kill(); process.wait(timeout=5)  # No graceful shutdown or timer cleanup.
                process = start()
                a.register()  # exact endpoint resume preserves subscriptions
                self.assertEqual(set(a.sync()),{iid})
                import json
                state = json.loads((root/'db'/'state.json').read_text())
                self.assertEqual(state['incidents'][iid]['deliveries']['1']['Alice'],'UNCONFIRMED')
                self.assertEqual(state['status_reports'][iid]['Alice']['status'],'LEFT_AREA')
                self.assertEqual(a.get_attachment(iid,None).read_bytes(),b'map payload')
                pub.close_incident(iid,'Resolved')
                wait_until(lambda: a.versions.get(iid)==2)
                self.assertEqual(a.sync(),{})
            finally:
                for c in clients:
                    c.shutdown(deregister=process is not None and process.poll() is None)
                if process is not None and process.poll() is None:
                    process.terminate(); process.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
