import subprocess


def check_disk(mount: str) -> str:
    proc = subprocess.Popen(f"df -h {mount}", shell=True, stdout=subprocess.PIPE)
    out, _ = proc.communicate()
    return out.decode("utf-8", errors="ignore")
