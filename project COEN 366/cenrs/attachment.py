"""Section 2.9: UDP discovery and direct TCP attachment transfer."""
import socket
import threading
import tempfile
import os
import zlib
from pathlib import Path
from urllib.parse import quote, unquote

TIMEOUT = 10
CHUNK = 65536


def encode_name(name):
    if not name or name in ('.', '..', 'NONE') or any(c in name for c in '/\\:<>|?*\"') or any(ord(c) < 32 for c in name) or name.endswith(('.', ' ')):
        raise ValueError('Invalid filename')
    if len(name.encode('utf-8')) > 240:
        raise ValueError('Filename too long')
    if name.split('.')[0].upper() in {'CON', 'PRN', 'AUX', 'NUL', *(f'COM{i}' for i in range(1, 10)), *(f'LPT{i}' for i in range(1, 10))}:
        raise ValueError('Reserved filename')
    return quote(name, safe='')


def discover(db, parts, address):
    rq = parts[1] if len(parts) > 1 else '0'
    iid = parts[2] if len(parts) > 2 else 'UNKNOWN'
    def deny(reason):
        return f'ATTACH_DENIED {rq} {iid} {reason}'
    if len(parts) != 4:
        return deny('Malformed_Request')
    with db.lock:
        if not any((u['ip'], u['udp_port']) == address and u['role'] in ('SUBSCRIBER', 'BOTH') for u in db.users.values()):
            return deny('Unauthorized_Requester')
        incident = db.incidents.get(iid)
        if not incident or incident.get('status') != 'ACTIVE':
            return deny('Incident_Not_Active')
        if parts[3] == 'NONE' or incident.get('attachment') != parts[3]:
            return deny('Attachment_Mismatch')
        publisher = incident.get('publisher')
        peer = db.users.get(publisher)
        if not peer or peer['role'] not in ('PUBLISHER', 'BOTH'):
            return deny('Publisher_Unavailable')
        return f"ATTACH_INFO {rq} {iid} {publisher} {peer['ip']} {peer['tcp_port']} {parts[3]}"


def send_line(sock, message):
    print('Sending TCP:', message, flush=True)
    sock.sendall((message + '\n').encode())


def read_line(stream):
    line = stream.readline(8193)
    if not line.endswith(b'\n') or len(line) > 8192:
        raise ValueError('Incomplete_or_invalid_header')
    message = line.decode().strip()
    print('Received TCP:', message, flush=True)
    return message.split()


class PeerServer:
    def __init__(self, port):
        self.files = {}
        self.lock = threading.Condition()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('0.0.0.0', port))
        self.sock.listen()
        self.sock.settimeout(0.5)
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self.listen, daemon=True)
        self.thread.start()

    def offer(self, iid, path):
        path = Path(path).resolve(strict=True)
        if not path.is_file():
            raise ValueError('Not a file')
        with self.lock:
            self.files[iid, encode_name(path.name)] = path
            self.lock.notify_all()

    def withdraw(self, iid):
        with self.lock:
            for key in list(self.files):
                if key[0] == iid:
                    del self.files[key]

    def close(self):
        self.stopped.set()
        self.thread.join()
        self.sock.close()

    def listen(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        with conn:
            conn.settimeout(TIMEOUT)
            rq, iid, name = '0', 'UNKNOWN', 'UNKNOWN'
            started = False
            try:
                with conn.makefile('rb') as stream:
                    parts = read_line(stream)
                    if len(parts) != 5 or parts[0] != 'GET_ATTACHMENT':
                        raise ValueError('Malformed_Request')
                    _, rq, _, iid, name = parts
                    with self.lock:
                        self.lock.wait_for(lambda: (iid, name) in self.files, timeout=0.8)
                        path = self.files.get((iid, name))
                    if path is None:
                        raise ValueError('Unknown_Attachment')
                    
                    # Create original and compressed file snapshots
                    with path.open('rb') as source, \
                            tempfile.TemporaryFile() as snapshot, \
                            tempfile.TemporaryFile() as compressed:

                        size = crc = 0

                        # Initialize the compressor
                        compressor = zlib.compressobj(level=6)

                        # Read, compress and calculate the checksum
                        while chunk := source.read(CHUNK):
                            snapshot.write(chunk)
                            compressed.write(compressor.compress(chunk))
                            size += len(chunk)
                            crc = zlib.crc32(chunk, crc)

                        # Finish compression
                        compressed.write(compressor.flush())
                        compressed_size = compressed.tell()

                        # Use compression only if it reduces the file size
                        if compressed_size < size:
                            transfer = compressed
                            transfer_size = compressed_size
                            savings = (1 - compressed_size / size) * 100

                            header = (
                                f'ATTACH_DATA {rq} {iid} {name} '
                                f'{size} {crc:08X} ZLIB {compressed_size}'
                            )

                            print('[COMPRESSION] Compression enabled')
                            print(f'[COMPRESSION] Original size: {size} bytes')
                            print(f'[COMPRESSION] Compressed size: {compressed_size} bytes')
                            print(f'[COMPRESSION] Space saved: {savings:.2f}%')

                        else:
                            transfer = snapshot
                            transfer_size = size

                            header = (
                                f'ATTACH_DATA {rq} {iid} {name} '
                                f'{size} {crc:08X}'
                            )

                            print('[COMPRESSION] Compression not beneficial')
                            print(f'[COMPRESSION] Sending original {size} bytes')

                        # Send the header and selected file data
                        transfer.seek(0)
                        send_line(conn, header)
                        started = True

                        while chunk := transfer.read(CHUNK):
                            conn.sendall(chunk)

                    reply = read_line(stream)
                    if reply != ['ATTACH_OK', rq, iid, name]:
                        print('Transfer not confirmed:', reply)
                    else:
                        print(f'Transfer confirmed: {size} original bytes, 'f'{transfer_size} payload bytes transmitted')
            except (OSError, ValueError) as exc:
                print('Publisher transfer failed:', exc)
                if not started:
                    try:
                        send_line(conn, f'ATTACH_ERROR {rq} {iid} {name} File_Unavailable' if isinstance(exc, OSError) else f'ATTACH_ERROR {rq} {iid} {name} {exc}')
                    except OSError:
                        pass


def download(endpoint, rq, subscriber, iid, name, directory):
    decoded = unquote(name)
    if encode_name(decoded) != name:
        raise ValueError('Invalid filename encoding')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / decoded
    temp = None
    with socket.create_connection(endpoint, timeout=TIMEOUT) as conn:
        with conn.makefile('rb') as stream:
            send_line(conn, f'GET_ATTACHMENT {rq} {subscriber} {iid} {name}')
            publisher_error = False
            try:
                header = read_line(stream)
                if header[:1] == ['ATTACH_ERROR']:
                    if len(header) != 5 or header[1:4] != [rq, iid, name]:
                        raise ValueError('Invalid_Error_Header')
                    publisher_error = True
                    raise ValueError('Publisher_Error_' + header[4])
                                # Accept both compressed and uncompressed headers
                if len(header) not in (6, 8) or header[:4] != ['ATTACH_DATA', rq, iid, name]:
                    raise ValueError('Invalid_Header')

                size = int(header[4])

                if size < 0 or len(header[5]) != 8:
                    raise ValueError('Invalid_Header')

                expected = int(header[5], 16)

                # Determine whether the attachment is compressed
                compressed = len(header) == 8

                if compressed:
                    if header[6] != 'ZLIB':
                        raise ValueError('Unsupported_Compression')

                    transfer_size = int(header[7])

                    if not 0 < transfer_size < size:
                        raise ValueError('Invalid_Compressed_Size')

                    decompressor = zlib.decompressobj()

                    print('[COMPRESSION] Receiving compressed attachment')
                    print(f'[COMPRESSION] Original size: {size} bytes')
                    print(f'[COMPRESSION] Compressed size: {transfer_size} bytes')

                else:
                    transfer_size = size
                    decompressor = None

                remaining = transfer_size
                crc = 0
                received_size = 0

                                # Receive and decompress the attachment
                with tempfile.NamedTemporaryFile(dir=directory, delete=False) as output:
                    temp = output.name

                    while remaining:
                        chunk = stream.read(min(CHUNK, remaining))

                        if not chunk:
                            raise ValueError('Incomplete_Transfer')

                        remaining -= len(chunk)

                        # Decompress the received data if necessary
                        if compressed:
                            try:
                                chunk = decompressor.decompress(
                                    chunk, size - received_size + 1
                                )
                            except zlib.error as exc:
                                raise ValueError('Decompression_Failed') from exc

                            if decompressor.unused_data or decompressor.unconsumed_tail:
                                raise ValueError('Invalid_Compressed_Data')

                        # Verify that the original file size is not exceeded
                        received_size += len(chunk)

                        if received_size > size:
                            raise ValueError('Size_Mismatch')

                        output.write(chunk)
                        crc = zlib.crc32(chunk, crc)

                    # Verify that the compressed stream is complete
                    if compressed and not decompressor.eof:
                        raise ValueError('Incomplete_Compressed_Data')

                # Verify the reconstructed file size
                if received_size != size:
                    raise ValueError('Size_Mismatch')

                # Verify the original file checksum
                if crc != expected:
                    raise ValueError('Checksum_Mismatch')

                if compressed:
                    print('[COMPRESSION] Decompression successful')
                    print('[COMPRESSION] CRC32 verification passed')

                os.replace(temp, target)
                temp = None
            except (OSError, ValueError) as exc:
                try:
                    if not publisher_error:
                        send_line(conn, f'ATTACH_ERROR {rq} {iid} {name} ' + ('Transfer_IO_Error' if isinstance(exc, OSError) else str(exc).replace(' ', '_')))
                except OSError:
                    pass
                raise
            finally:
                if temp is not None:
                    os.unlink(temp)
            send_line(conn, f'ATTACH_OK {rq} {iid} {name}')
            
            print(f'Downloaded {size} bytes to {target}')

            if compressed:
                savings = (1 - transfer_size / size) * 100

                print(f'[COMPRESSION] Payload received: {transfer_size} bytes')
                print(f'[COMPRESSION] Original file size: {size} bytes')
                print(f'[COMPRESSION] Space saved: {savings:.2f}%')
    return target
