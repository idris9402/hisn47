# Changelog

## 0.2.0
- Custom secret patterns: `[secrets.extra_patterns]` in the policy file, or `Policy(secret_patterns=...)`. A named group `secret` redacts only that part.
- New built-in rules: `bearer_token`, `url_secret_param` (`?key=`, `&token=`), `env_secret_assignment` (`MY_SERVICE_KEY=...`).
- `Guard.run(run_id)` tags audit records with a `run_id`; `current_run_id()` exposes it to other layers.
- README: scope and limits section.

## 0.1.2
- `protect()` binds positional arguments to parameter names.

## 0.1.1
- `Policy()` keeps the default blocked-argument patterns.
- `protect()` scans structured results (dict, list, tuple, set, bytes, nested).
- `redact_secrets = false` now blocks instead of leaking.

## 0.1.0
- First release: prompt-injection detection, secret scanning, tool policy, audit log, CLI.
