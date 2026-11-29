"""Thread-safe persistent server state. One atomic JSON snapshot per change."""
import json
import os
import tempfile
import threading
from pathlib import Path


class Database:
    def __init__(self, directory='data'):
        self.lock = threading.RLock()
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / 'state.json'
        self.users = {}
        self.subscriptions = {}
        self.incidents = {}
        self.status_reports = {}
        self.load()

    def load(self):
        with self.lock:
            if self.path.exists():
                state = json.loads(self.path.read_text(encoding='utf-8'))
            else:
                # Import the original team's four-file database, if present.
                state = {}
                for key, filename in [('users','users.json'), ('subscriptions','subscriptions.json'),
                                      ('incidents','incidents.json'), ('status_reports','status.json')]:
                    old = self.directory / filename
                    state[key] = json.loads(old.read_text(encoding='utf-8')) if old.exists() else {}
            for key in ('users','subscriptions','incidents','status_reports'):
                value = state.get(key, {})
                if not isinstance(value, dict):
                    raise ValueError(f'Invalid database field: {key}')
                setattr(self, key, value)
            # Older publication bridge omitted incident_id and delivery metadata.
            for iid, incident in self.incidents.items():
                if 'incident_id' not in incident:
                    # The old bridge stored wire tokens, not decoded text.
                    from incident import decode_text
                    for field in ('title', 'description'):
                        if field in incident:
                            incident[field] = decode_text(incident[field])
                    incident['incident_id'] = iid
            # The old STATUS_REPORT handler stored invalid flat values; do not invent statuses.
            for iid, reports in list(self.status_reports.items()):
                if not isinstance(reports, dict):
                    print(f'Ignoring invalid legacy status record: {iid}', flush=True)
                    del self.status_reports[iid]

    def save(self):
        with self.lock:
            state = {key: getattr(self, key) for key in
                     ('users','subscriptions','incidents','status_reports')}
            temp = None
            try:
                with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=self.directory,
                                                 delete=False) as f:
                    temp = f.name
                    json.dump(state, f, indent=2, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp, self.path)
                temp = None
                if os.name == 'posix':
                    fd = os.open(self.directory, os.O_RDONLY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            finally:
                if temp is not None:
                    os.unlink(temp)

    def add_user(self, username, role, ip, udp_port, tcp_port):
        with self.lock:
            if username in self.users:
                return False
            self.users[username] = dict(role=role, ip=ip, udp_port=udp_port, tcp_port=tcp_port)
            self.save()
            return True

    def remove_user(self, username):
        with self.lock:
            if username not in self.users:
                return False
            del self.users[username]
            self.subscriptions.pop(username, None)
            # Retain historical incident/status/delivery records.
            self.save()
            return True

    def add_subscription(self, username, zone, alert_type):
        with self.lock:
            subscription = dict(zone=zone, type=alert_type)
            entries = self.subscriptions.setdefault(username, [])
            if subscription not in entries:
                entries.append(subscription)
                self.save()

    def remove_subscription(self, username, zone, alert_type):
        with self.lock:
            entries = self.subscriptions.get(username, [])
            self.subscriptions[username] = [s for s in entries if s != dict(zone=zone, type=alert_type)]
            self.save()

    def add_incident(self, incident_id, incident_data):
        with self.lock:
            self.incidents[incident_id] = incident_data
            self.save()

    def get_active_incidents(self):
        with self.lock:
            return {iid: i.copy() for iid, i in self.incidents.items() if i.get('status') == 'ACTIVE'}
