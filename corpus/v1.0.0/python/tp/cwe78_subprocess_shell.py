import subprocess


def run_git_grep(pattern: str) -> str:
    res = subprocess.run(f"git grep {pattern}", shell=True, capture_output=True, text=True)
    return res.stdout
