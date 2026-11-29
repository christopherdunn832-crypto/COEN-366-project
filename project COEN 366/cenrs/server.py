"""Run the integrated CENRS Emergency Server."""
import argparse
import logging
import threading
from database import Database
from udp_server import UDPServer
from tcp_server import TCPServer


class EmergencyServer:
    def __init__(self, host='0.0.0.0', udp_port=5000, tcp_port=6000, data_dir='data', ack_timeout=2.0):
        self.db = Database(data_dir)
        self.udp = UDPServer(host, udp_port, self.db, ack_timeout)
        try:
            self.tcp = TCPServer(host, tcp_port, self.db, self.udp.alerts)
        except Exception:
            self.udp.close()
            raise
        self.threads = [threading.Thread(target=service.start, daemon=True)
                        for service in (self.udp, self.tcp)]

    def start(self):
        for thread in self.threads:
            thread.start()

    def close(self):
        self.udp.stop()
        self.tcp.close()
        for thread in self.threads:
            if thread.is_alive():
                thread.join()
        self.udp.close()


def main():
    parser = argparse.ArgumentParser(description='CENRS Emergency Server')
    parser.add_argument('--host', default='0.0.0.0')
    parser.add_argument('--udp-port', type=int, default=5000)
    parser.add_argument('--tcp-port', type=int, default=6000)
    parser.add_argument('--data-dir', default='data')
    parser.add_argument('--ack-timeout', type=float, default=2.0)
    args = parser.parse_args()
    if not (1 <= args.udp_port <= 65535 and 1 <= args.tcp_port <= 65535 and args.ack_timeout > 0):
        parser.error('Invalid ports or acknowledgement timeout')
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(name)s] %(message)s')
    server = EmergencyServer(args.host, args.udp_port, args.tcp_port, args.data_dir, args.ack_timeout)
    server.start()
    try:
        while all(t.is_alive() for t in server.threads):
            for thread in server.threads:
                thread.join(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        server.close()


if __name__ == '__main__':
    main()
