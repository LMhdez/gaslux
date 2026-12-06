import concurrent.futures
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent

def heads(repo):
    result = subprocess.run(
        ['git', 'ls-remote', '--heads', f'https://github.com/{repo}.git'],
        capture_output=True, text=True, timeout=30, check=True,
        env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'},
    )
    return dict(line.split('\t', 1)[::-1] for line in result.stdout.splitlines())

def scan(fork):
    family, repo = fork
    try:
        refs = heads(repo)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        return {'family': family, 'repo': repo, 'error': type(error).__name__}
    return {'family': family, 'repo': repo, 'refs': refs}

forks = [(family, row['full_name']) for family in ('libertix', 'hop')
         for row in json.loads((ROOT / 'api' / f'{family}-forks.json').read_text())]
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    records = list(pool.map(scan, forks))
(ROOT / 'fork-heads.json').write_text(json.dumps(records, indent=2) + '\n')
print(f'{len(records)} forks, {sum("error" in record for record in records)} failures')
