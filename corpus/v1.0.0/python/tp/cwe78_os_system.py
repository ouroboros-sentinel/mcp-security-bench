import os


def ping_host(host: str) -> int:
    return os.system("ping -c 1 " + host)
