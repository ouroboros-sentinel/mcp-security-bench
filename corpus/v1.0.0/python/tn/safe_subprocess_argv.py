import subprocess


def git_status(repo_dir: str) -> str:
    res = subprocess.run(
        ["git", "-C", repo_dir, "status", "--short"],
        shell=False,
        capture_output=True,
        text=True,
        check=False,
    )
    return res.stdout
