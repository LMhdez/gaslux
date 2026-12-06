import concurrent.futures
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
OBJECTS = ROOT / 'objects.git'
records = json.loads((ROOT / 'fork-heads.json').read_text())
ENV = {**os.environ, 'GIT_TERMINAL_PROMPT': '0'}

def git(*args):
    return subprocess.run(['git', '-C', str(OBJECTS), *args], env=ENV, text=True,
                          capture_output=True, timeout=120)

def collect(fork):
    missing = {ref: tip for ref, tip in fork.get('refs', {}).items()
               if git('cat-file', '-e', f'{tip}^{{commit}}').returncode}
    if not missing:
        return None
    specs = [f'{tip}:refs/fork/{fork["repo"]}/{ref.removeprefix("refs/heads/")}'
             for ref, tip in missing.items()]
    try:
        result = git('fetch', '-q', '--no-tags', f'https://github.com/{fork["repo"]}.git', *specs)
    except subprocess.TimeoutExpired:
        return fork['repo']
    return fork['repo'] if result.returncode else None

def rank(fork):
    upstream = f'{fork["family"]}/main'
    output = []
    for branch, sha in fork.get('refs', {}).items():
        if git('cat-file', '-e', f'{sha}^{{commit}}').returncode:
            output.append({'branch': branch, 'sha': sha, 'status': 'unavailable'})
            continue
        if git('merge-base', '--is-ancestor', sha, upstream).returncode == 0:
            continue
        commits = git('cherry', upstream, sha)
        if commits.returncode:
            output.append({'branch': branch, 'sha': sha, 'status': 'unclassified'})
            continue
        unique = [line[2:] for line in commits.stdout.splitlines() if line.startswith('+ ')]
        if not unique:
            continue
        diff = git('diff', '--name-only', f'{upstream}...{sha}')
        paths = diff.stdout.splitlines()
        if diff.returncode:
            paths = git('ls-tree', '-r', '--name-only', sha).stdout.splitlines()
        code = sum(path.startswith(('engine/', 'src/', 'Installation/', 'Scripts/', 'assets/live/'))
                   for path in paths)
        tests = sum(path.startswith(('tests/', 'auto_tests/tests/', 'Libertix.Tests/', 'PowerShell.Tests/'))
                    for path in paths)
        output.append({'branch': branch, 'sha': sha, 'commits': unique,
                       'relation': 'forked' if diff.returncode == 0 else 'no common ancestor',
                       'paths': paths, 'code': code, 'tests': tests})
    return {'repo': fork['repo'], 'family': fork['family'], 'candidates': output}

with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    failures = [item for item in pool.map(collect, records) if item]
    inventory = list(pool.map(rank, records))
(ROOT / 'fork-audit.json').write_text(json.dumps({'fetch_failures':failures,'forks':inventory}, indent=2)+'\n')
for row in inventory:
    for branch in row['candidates']:
        print(row['repo'], branch['branch'], branch['sha'][:10], len(branch.get('commits',[])),
              branch.get('code',0), branch.get('tests',0), branch.get('status',''), sep='\t')
