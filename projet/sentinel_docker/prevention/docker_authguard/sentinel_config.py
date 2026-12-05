"""Read the documented simple sentinel.conf mapping; reject unsupported syntax."""
import re
from pathlib import Path


def read_config(path):
    cfg = {}
    section = None
    for n, original in enumerate(Path(path).read_text().splitlines(), 1):
        line = original.split('#', 1)[0].rstrip()
        if not line.strip():
            continue
        m = re.fullmatch(r'([a-z_]+):', line)
        if m:
            section = m.group(1)
            if section not in ('prevention', 'detection') or section in cfg:
                raise ValueError(f'Unknown/duplicate section at line {n}')
            cfg[section] = {}
            continue
        m = re.fullmatch(r'  ([a-z_]+):[ \t]+([^\s]+)', line)
        if not m or section is None:
            raise ValueError(f'Unsupported configuration syntax at line {n}')
        key, value = m.groups()
        if key in cfg[section]:
            raise ValueError(f'Duplicate {section}.{key}')
        cfg[section][key] = value
    for sec, modes, allowed in (
        ('prevention', ('fail-open', 'fail-closed'), {'enabled', 'mode'}),
        ('detection', ('detect', 'enforce'), {'enabled', 'mode', 'webhook_port', 'audit_log'}),
    ):
        fields = cfg.get(sec, {})
        if set(fields) - allowed or fields.get('enabled') not in ('true', 'false') or fields.get('mode') not in modes:
            raise ValueError(f'Invalid or missing {sec} settings')
    # The supplied webhook interface uses a fixed port; do not silently accept changes.
    if cfg['detection'].get('webhook_port', '5000') != '5000':
        raise ValueError('Current team installer supports webhook_port 5000 only')
    if cfg['detection'].get('audit_log', '/var/log/sentinel/audit.jsonl') != '/var/log/sentinel/audit.jsonl':
        raise ValueError('Current team audit path must remain /var/log/sentinel/audit.jsonl')
    return cfg


if __name__ == '__main__':
    import sys
    c = read_config(sys.argv[1])
    print(c['prevention']['enabled'], c['prevention']['mode'], c['detection']['enabled'], c['detection']['mode'])
