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

    # Display delivery statistics for all incidents
    def print_statistics(self):
        statistics = self.udp.alerts.get_delivery_statistics()

        print("\n" + "=" * 50)
        print("          CENRS DELIVERY STATISTICS")
        print("=" * 50)

        if not statistics:
         print("No incidents recorded.")

        for stats in statistics:
            print(f"\nIncident ID:             {stats['incident_id']}")
            print(f"Current version:         {stats['version']}")
            print(f"Unique recipients:       {stats['recipients']}")
            print(f"Total deliveries:        {stats['total_deliveries']}")
            print(f"No ACK required:         {stats['sent']}")
            print(f"ACKs required:           {stats['ack_required']}")
            print(f"Confirmed deliveries:    {stats['confirmed']}")
            print(f"Pending deliveries:      {stats['pending']}")
            print(f"Unconfirmed deliveries:  {stats['unconfirmed']}")
            print(f"Total transmissions:     {stats['total_transmissions']}")
            print(f"Retransmissions:         {stats['total_retransmissions']}")

            if stats['ack_required']:
                print(f"Confirmation rate:       {stats['confirmation_rate']:.2f}%")
            else:
                print("Confirmation rate:       N/A")

            if stats['confirmed'] and stats['average_ack_time'] > 0:
                print(f"Average ACK time:        {stats['average_ack_time']:.3f} s")
            else:
                print("Average ACK time:        N/A")

            print("-" * 50)

        print("=" * 50 + "\n")


    # Handle commands entered in the server console
    def console(self):
        print("\nServer commands:")
        print("  stats - Display delivery statistics")
        print("  help  - Display available commands\n")

        while True:
            try:
                command = input().strip().lower()

                if command == "stats":
                    self.print_statistics()

                elif command == "help":
                    print("stats - Display delivery statistics")
                    print("help  - Display available commands")

                elif command:
                    print("Unknown command. Type 'help'.")

            except (EOFError, KeyboardInterrupt):
                break


    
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

    # Start the console in a separate thread to avoid blocking the server
    console_thread = threading.Thread(
        target=server.console,
        daemon=True
    )
    console_thread.start()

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
