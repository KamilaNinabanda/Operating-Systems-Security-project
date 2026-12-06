# DockerAuthGuard — enhanced prevention module

INSE 6130 / Sentinel_Docker integration candidate. This directory is independent of the team's original AuthZ and Falco source files. The common installer enables it only for the team's secure prevention mode; DockerAuthGuard itself never operates fail-open.

## Profiles

- `standalone` (default for the Python entry point): original v3 policy, including strict full-ID registry-based lifecycle enforcement and default-deny for other endpoints.
- `sentinel-compatible` (selected by the supplied integrated service): retains the original fail-closed creation validation, including missing/invalid/ambiguous JSON, privilege, mount, capability, device, namespace and networking restrictions. Other canonical API operations are delegated to the existing Docker/authorization layer, as specified by the team architecture. This permits the existing runtime responder to inspect, pause, stop, and disconnect containers and permits normal Docker CLI operations. It does not authenticate the responder or enforce registry-based startup in this profile.

Both profiles retain request/response correlation and SQLite tracking of successful, policy-approved creations. Registry membership is audit information in the compatible profile; it is not a security authorization decision for lifecycle operations. Revocation on successful deletion is tracked for full container IDs. Deletion via names/short IDs or while the service is inactive can leave stale records. Records are not proof of current container integrity. Never use this as the sole Docker security boundary.

The original AuthZ service and its image policy remain separate. The integrated plugin has its own socket `/run/docker/plugins/authguard.sock`, unit `docker-authguard.service`, code directory `/opt/sentinel/prevention/docker_authguard`, database `/var/lib/sentinel/authguard/approved.sqlite`, and structured journal (`journalctl -u docker-authguard`). Logs are not merged into the detector's audit file.

## Tests (offline; no Docker required)

From this directory:

```bash
python3 -m unittest discover -s tests -v
```

The suite includes original policy/registry tests, new compatible-profile tests, config and daemon registration tests, and a Linux Unix-socket callback test. These do not establish live Docker/Falco integration or complete attack coverage.

## Integrated live check (isolated VM only)

After the team's existing installer has completed with both layers enabled and the `fail-closed` / `enforce` settings:

```bash
sudo python3 prevention/docker_authguard/verify_authguard.py --i-confirm-isolated --expect-detection
```

Run from `projet/sentinel_docker/`. This checks actual plugin registration, profile, service/process presence, legitimate local Alpine creation/start/exit/deletion, SQLite registration and revocation. It does not restart services, change authorization settings, pull an image or execute an attack. Preload `alpine:3.20` before isolation. A failed check is a failed check, not a reason to disable authorization. Falco process presence alone does not establish detection or containment. The team must run its existing isolated-lab validation separately.
