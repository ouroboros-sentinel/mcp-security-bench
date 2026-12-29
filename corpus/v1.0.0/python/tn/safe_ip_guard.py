import ipaddress
import socket
from urllib.parse import urlparse


def is_public_host(url: str) -> bool:
    host = urlparse(url).hostname or ""
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    return ip.is_global
