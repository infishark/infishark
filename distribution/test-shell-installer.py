#!/usr/bin/env python3
"""Exercise installer downloads, release pinning, and failure preservation."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ['x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu', 'x86_64-apple-darwin', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc']
with tempfile.TemporaryDirectory(prefix='infishark-install-tests-') as temp:
    root = Path(temp)
    shims = root / 'shims'; shims.mkdir()
    archive = root / 'package.tar.gz'
    payload = b'#!/bin/sh\nprintf "infishark 0.3.2\\n"\n'
    with tarfile.open(archive, 'w:gz') as tar:
        info = tarfile.TarInfo('infishark'); info.size = len(payload); info.mode = 0o755
        tar.addfile(info, io.BytesIO(payload))
    missing = root / 'missing.tar.gz'
    with tarfile.open(missing, 'w:gz') as tar:
        info = tarfile.TarInfo('other'); info.size = 1; tar.addfile(info, io.BytesIO(b'x'))
    (shims / 'uname').write_text('#!/bin/sh\ncase "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; *) exit 1;; esac\n')
    (shims / 'curl').write_text('''#!/usr/bin/env python3
import hashlib,json,os,shutil,sys
from pathlib import Path
args=sys.argv[1:];url=next(s for s in args if s.startswith('https://'))
with open(os.environ['TEST_REQUESTS'],'a') as f:f.write(url+'\\n')
case=os.environ['TEST_CASE'];archive=Path(os.environ['TEST_ARCHIVE']);digest=hashlib.sha256(archive.read_bytes()).hexdigest();size=archive.stat().st_size
targets=json.loads(os.environ['TEST_TARGETS'])
if url.endswith('/cli/latest.txt'):
 if case in ('github-fallback','both-unavailable','github-no-checksum'):sys.exit(22)
 body='infishark-cli-release 1\\nversion 0.3.2\\nrevision 1\\n'+''.join('asset '+t+' '+digest+' '+str(size)+'\\n' for t in targets)
 if case=='invalid-manifest':body=body.replace('0.3.2','../0.3.2')
 if case=='duplicate-target':body=body.replace(targets[-1],targets[0])
 if case=='incomplete-release':body='\\n'.join(body.splitlines()[:-1])+'\\n'
 if case=='wrong-size':body=body.replace(' '+str(size)+'\\n',' '+str(size+1)+'\\n')
 Path(args[args.index('-o')+1]).write_text(body);sys.exit(0)
if url.endswith('/releases/latest'):
 if case=='both-unavailable':sys.exit(22)
 print('https://github.com/infishark/infishark/releases/tag/v0.3.2',end='');sys.exit(0)
if url.endswith('/SHA256SUMS'):
 body=''.join(digest+'  infishark-'+t+'.tar.gz\\n' for t in targets)
 if case=='github-no-checksum':body=''
 Path(args[args.index('-o')+1]).write_text(body);sys.exit(0)
assert '/v0.3.2/r1/infishark-' in url or '/releases/download/v0.3.2/infishark-' in url,url
if case=='asset-unavailable':sys.exit(22)
if case=='corrupt-archive':
 body=bytearray(archive.read_bytes());body[-1]^=1;Path(args[args.index('-o')+1]).write_bytes(body)
else:shutil.copyfile(archive,args[args.index('-o')+1])
''')
    for script in shims.iterdir(): script.chmod(0o755)
    cases = [('r2-linux', 'Linux', 'x86_64', True), ('r2-linux-arm', 'Linux', 'aarch64', True), ('r2-mac', 'Darwin', 'x86_64', True), ('r2-mac-arm', 'Darwin', 'arm64', True)]
    cases += [(name, 'Linux', 'x86_64', name == 'github-fallback') for name in ['github-fallback', 'corrupt-archive', 'invalid-manifest', 'duplicate-target', 'incomplete-release', 'wrong-size', 'asset-unavailable', 'both-unavailable', 'github-no-checksum', 'missing-executable']]
    results = []
    for name, system, arch, success in cases:
        work = root / name; work.mkdir(); dest = work / 'bin'; dest.mkdir()
        binary = dest / 'infishark'; binary.write_bytes(b'previous executable')
        requests = work / 'requests.txt'; requests.touch()
        env = dict(os.environ, PATH=str(shims) + os.pathsep + os.environ['PATH'], INFISHARK_BIN_DIR=str(dest), INFISHARK_SYSTEM_LINK='0', TEST_CASE=name, TEST_OS=system, TEST_ARCH=arch, TEST_ARCHIVE=str(missing if name == 'missing-executable' else archive), TEST_TARGETS=json.dumps(TARGETS), TEST_REQUESTS=str(requests))
        result = subprocess.run(['sh', str(ROOT / 'install.sh')], env=env, text=True, capture_output=True, timeout=15)
        assert (result.returncode == 0) == success, (name, result.stdout, result.stderr)
        if success: assert binary.read_bytes() == payload, name
        else: assert binary.read_bytes() == b'previous executable', name
        urls = requests.read_text().splitlines()
        assert sum(url.endswith('/cli/latest.txt') for url in urls) == 1
        if name not in ('github-fallback', 'both-unavailable', 'github-no-checksum'): assert all('github.com' not in url for url in urls), (name, urls)
        assert not list(dest.glob('.infishark-install.*'))
        results.append({'case': name, 'passed': True})
    print(json.dumps({'shell_installer_cases': results}, indent=2))
