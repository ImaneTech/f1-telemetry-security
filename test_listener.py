import socket

from config import DEFAULT_BUFFER_SIZE, DEFAULT_UDP_HOST, DEFAULT_UDP_PORT

UDP_IP = DEFAULT_UDP_HOST
UDP_PORT = DEFAULT_UDP_PORT

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((UDP_IP, UDP_PORT))

print(f"Listening on {UDP_IP}:{UDP_PORT}...")

while True:
    data, addr = sock.recvfrom(DEFAULT_BUFFER_SIZE)
    print(f"Received {len(data)} bytes from {addr}")