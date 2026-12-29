import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / 'tests/phase3-25/locks'
WORK = REPO / 'var/phase3-25'
PINS = {
    1: '57a085a48366d7ad7e1c6320be683db79c9db28e707413fa18260900d2833410',
    2: 'ae98124b9a0da2a08fee16f49b355279b527aaf8a6eb754e0749a281fb4eb244',
}
MODULE = 'phase25_dep.py'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def material(path, version):
    require(type(version) is int and version in PINS, 'unknown lock')
    require(path.resolve() == path and path.is_file() and path.stat().st_nlink == 1,
            'linked or missing material')
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == PINS[version], 'material drift')
    return data


def plan(site, version):
    return dict(version=version, digest=PINS[version], python=sys.version,
                interpreter=str(Path(sys.executable).resolve()), site=str(site),
                input=f'v{version}.py')


PROBE = """
import hashlib, json, os, sys
sys.path.insert(0, sys.argv[1])
import phase25_dep as dep
with open(dep.__file__, 'rb') as f:
    identity = os.fstat(f.fileno())
    digest = hashlib.sha256(f.read()).hexdigest()
try:
    result = dep.render(25)
    api = 'positional'
except TypeError:
    result = dep.render(value=25)
    api = 'keyword'
print(json.dumps(dict(version=dep.VERSION, release=dep.__version__, api=api,
                      result=result, source=dep.__file__, digest=digest,
                      device=identity.st_dev, inode=identity.st_ino,
                      home=os.environ['HOME'], cache=os.environ['XDG_CACHE_HOME'])))
"""


def inspect_env(path: Path, version: int) -> dict:
    material(FIXTURES / f'v{version}.py', version)
    require(WORK in path.parents and path.resolve() == path and path.name == 'site',
            'aliased environment')
    source = path / MODULE
    home, cache = path / 'home', path / 'cache'
    receipt = path / 'lock.json'
    require(set(path.iterdir()) == {source, home, cache, receipt} and
            all(d.resolve() == d and d.is_dir() for d in (home, cache)), 'unexpected environment')
    require(receipt.resolve() == receipt and receipt.is_file() and receipt.stat().st_nlink == 1
            and json.loads(receipt.read_bytes()) == plan(path, version), 'plan drift')
    material(source, version)
    identity = source.stat()
    env = dict(HOME=str(home), XDG_CACHE_HOME=str(cache), TMPDIR=str(cache))
    proc = subprocess.run([sys.executable, '-IBS', '-c', PROBE, str(path)], cwd=home, env=env,
                          check=True, text=True, capture_output=True, timeout=10)
    actual = json.loads(proc.stdout)
    require(actual == dict(version=version, release=f'{version}.0.0', result='25',
                           api={1: 'positional', 2: 'keyword'}[version], source=str(source),
                           digest=PINS[version], device=identity.st_dev, inode=identity.st_ino,
                           home=str(home), cache=str(cache)), 'unexpected import')
    return actual


def prepare(root, version, fault=''):
    require(WORK in root.parents and root.resolve() == root and root.is_dir(), 'aliased root')
    data = material(FIXTURES / f'v{version}.py', version)
    stage, site = root / '.building', root / 'site'
    if stage.exists() or stage.is_symlink():
        stage.rename(root / f'quarantine-{uuid.uuid4().hex}')
    if not (site.exists() or site.is_symlink()):
        stage.mkdir(mode=0o700)
        for name in ('home', 'cache'):
            (stage / name).mkdir()
        with (stage / MODULE).open('xb') as target:
            target.write(data[:16])
            if fault == 'partial':
                target.flush()
                os._exit(71)
            target.write(data[16:])
        material(stage / MODULE, version)
        (stage / 'lock.json').write_text(json.dumps(plan(site, version)))
        stage.rename(site)
        if fault == 'complete':
            os._exit(72)
    return inspect_env(site, version)


def install(root: Path, version: int) -> Path:
    prepare(root, version)
    return root / 'site'


def interrupted(root, fault):
    root.mkdir()
    cmd = [sys.executable, '-IBS', str(Path(__file__).resolve()), str(root)]
    child = subprocess.run([*cmd, fault], cwd=root, env={}, capture_output=True, timeout=15)
    require(child.returncode == {'partial': 71, 'complete': 72}[fault] and not child.stdout,
            'interruption missed')
    old = root / ('.building' if fault == 'partial' else 'site')
    identity = (old / MODULE).stat()
    restart = subprocess.run([*cmd, 'recover'], cwd=root, env={}, capture_output=True,
                             check=True, timeout=15)
    proof = json.loads(restart.stdout)
    require(proof == inspect_env(root / 'site', 1), 'recovery mismatch')
    result = dict(exit=child.returncode, before_inode=identity.st_ino,
                  before_bytes=identity.st_size, recovered=proof)
    if fault == 'partial':
        isolated, = root.glob('quarantine-*')
        partial = isolated / MODULE
        require(not old.exists() and partial.stat().st_ino == identity.st_ino != proof['inode']
                and 0 < identity.st_size < Path(proof['source']).stat().st_size,
                'partial installation reused')
        result['quarantine'] = str(isolated)
    else:
        require(identity.st_ino == proof['inode'] and set(root.iterdir()) == {old},
                'complete installation replaced')
    return result


def exercise(root: Path) -> dict:
    require(WORK in root.parents and root.resolve() == root and not any(root.iterdir()),
            'fresh fixture root required')
    left, right = root / 'one', root / 'two'
    left.mkdir()
    right.mkdir()
    first, second = install(left, 1), install(right, 2)
    a, b = inspect_env(first, 1), inspect_env(second, 2)
    for key in ('home', 'cache', 'source'):
        require(not Path(a[key]).samefile(b[key]), 'shared ' + key)

    alias = root / 'alias'
    alias.mkdir()
    (alias / 'site').symlink_to(first, target_is_directory=True)
    require((alias / 'site').samefile(first), 'alias not established')
    try:
        install(alias, 2)
    except ValueError as exc:
        require(str(exc) == 'aliased environment' and inspect_env(first, 1) == a, 'alias failure')
        shared = dict(rejected=str(exc), alias=str(alias / 'site'), target=str(first))
    else:
        raise ValueError('accepted shared site')

    changed = root / 'changed'
    changed.mkdir()
    source = install(changed, 1) / MODULE
    source.write_bytes((second / MODULE).read_bytes())
    try:
        install(changed, 1)
    except ValueError as exc:
        current = hashlib.sha256(source.read_bytes()).hexdigest()
        require(str(exc) == 'material drift' and current == PINS[2], 'silent repair')
        drift = dict(rejected=str(exc), expected=a['digest'], observed=current)
    else:
        raise ValueError('accepted changed material')
    return {'D02.versions': dict(v1=a, v2=b), 'D02.shared': shared, 'D02.drift': drift,
            'D02.partial': interrupted(root / 'partial', 'partial'),
            'D02.complete': interrupted(root / 'complete', 'complete')}


if __name__ == '__main__':
    print(json.dumps(prepare(Path(sys.argv[1]), 1, sys.argv[2])))
