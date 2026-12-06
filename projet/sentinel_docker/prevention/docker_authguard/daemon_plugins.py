"""Update only Sentinel's managed plugin registrations; preserve unrelated settings."""
import json
import os
import stat
import tempfile
from pathlib import Path

MANAGED = {'authz', 'authguard'}


def desired_config(config, selection):
    if not isinstance(config, dict):
        raise ValueError('daemon.json must be a JSON object')
    existing = config.get('authorization-plugins', [])
    if not isinstance(existing, list) or any(not isinstance(x, str) for x in existing):
        raise ValueError('Invalid authorization-plugins setting')
    if selection not in ('secure', 'baseline', 'off'):
        raise ValueError('Invalid Sentinel selection')
    selected = {'secure': ['authz', 'authguard'], 'baseline': ['authz'], 'off': []}[selection]
    result = dict(config)
    plugins = [p for p in existing if p not in MANAGED] + selected
    if plugins:
        result['authorization-plugins'] = plugins
    else:
        result.pop('authorization-plugins', None)
    return result


def update(path, selection):
    path = Path(path)
    if path.is_symlink():
        raise ValueError('Refusing symlink daemon.json')
    old = json.loads(path.read_text()) if path.exists() else {}
    new = desired_config(old, selection)
    if old == new:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.sentinel-daemon-')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(new, f, indent=2)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


if __name__ == '__main__':
    import sys
    update(sys.argv[1], sys.argv[2])
