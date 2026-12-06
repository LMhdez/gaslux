import concurrent.futures
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
OBJECTS = ROOT / 'objects.git'
snapshot = json.loads((ROOT / 'api/gaslux-open.json').read_text())
by_branch = {(row['head']['repo']['full_name'], row['head']['ref']): row['number']
             for row in snapshot if row['head']['repo']}
tip_to_prs = {}
for row in snapshot:
    tip_to_prs.setdefault(row['head']['sha'], []).append(row['number'])

def git(*args):
    return subprocess.run(['git', '-C', str(OBJECTS), *args], text=True, capture_output=True)

def ancestor(left, right):
    return git('merge-base', '--is-ancestor', left, right).returncode == 0

def inspect(row):
    number = row['number']
    base_ref = row['base']['ref']
    base = row['base']['sha']
    head = row['head']['sha']
    verified = git('rev-parse', f'refs/pr/gaslux/{number}').stdout.strip() == head
    base_available = not git('cat-file', '-e', f'{base}^{{commit}}').returncode
    dependency = by_branch.get((row['base']['repo']['full_name'], base_ref))
    same_tip = [peer for peer in tip_to_prs[head] if peer != number]
    details = {'pr': number, 'base_ref': base_ref, 'base': base, 'head': head,
               'head_verified': verified, 'base_available': base_available,
               'draft': row['draft'], 'parent_pr': dependency, 'same_head_prs': same_tip,
               'title': row.get('title')}
    if verified and base_available:
        log = git('cherry', base, head)
        if log.returncode == 0:
            patches = log.stdout.splitlines()
            details['unique_patch_count'] = sum(line.startswith('+ ') for line in patches)
            details['equivalent_patch_count'] = sum(line.startswith('- ') for line in patches)
        details['contained_in_base'] = ancestor(head, base)
        details['contained_in_main'] = ancestor(head, 'gaslux/main')
        details['contained_in_dev'] = ancestor(head, 'gaslux/dev')
        details['merge_base'] = git('merge-base', base, head).stdout.strip() or None
    return details

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    records = sorted(pool.map(inspect, snapshot), key=lambda row: row['pr'])
(ROOT / 'pr-graph.json').write_text(json.dumps(records, indent=2, ensure_ascii=False)+'\n')
print(f"{len(records)} PRs; {sum(r['head_verified'] and r['base_available'] for r in records)} pinned; "
      f"{sum(r['parent_pr'] is not None for r in records)} edges; "
      f"{sum(bool(r['same_head_prs']) for r in records)} PRs with shared heads")
for row in records:
    if row['pr'] in (438, 439, 443, 445, 446) or row.get('contained_in_main') or row.get('contained_in_dev'):
        print(row)
