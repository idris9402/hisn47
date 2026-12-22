# Changelog

## 0.3.3
- `[tools.path_rules.<tool>]`: a parameter that holds a path must stay inside a root (or a list of roots). The value is normalised first, so `repo/../other` is refused instead of being matched as text, and a relative value is read relative to the root. Backslashes count as separators and a NUL byte is refused.
- `[tools] path_resolve = true`: the check uses the real path (symlinks followed). Use it only when Hisn47 sees the same file system as the tool. Without it, a symlink inside the allowed root that points outside cannot be detected, because Hisn47 does not touch the file system. This is a known limit, not a guarantee.
- Both are off by default; `param_rules` is unchanged. Thanks to the Reddit reviewer who pointed out that a pattern such as `repo/.*` on the raw string lets `repo/../other` through.

## 0.3.2
- `[tools] flag_args` (`off` default, `ask`, `block`): option-like arguments (start with `-`) are checked on any tool, not only read tools. `flag_args_allow` lists tool-name globs that legitimately take such values.
- `[tools.param_rules.<tool>]`: a regex per parameter (tool names accept globs); the value, or each element of a list, must fully match or the call is blocked. Regexes are validated when the policy is built. Static check only: Hisn47 runs nothing, so it cannot confirm that a value is a real git ref the way the tool itself can.

## 0.3.1
- `[tools] flag_args_on_read` (`off` default, `write`, `ask`, `block`): a tool declared `read` (or hinted `readOnlyHint`) that receives an option-like argument (starts with `-`, e.g. `--output=/some/file`) is treated as a write, asked or blocked, whatever its hint says. Heuristic; off by default.

## 0.3.0
- Observe mode: `[session] mode = "observe"` records in the audit log (`observed`) and on `Decision.observed` which calls the session rule would have sent to a human or blocked, and changes nothing. Use it to see the prompt volume on your own runs before enforcing.
- MCP annotations: `check_tool(..., annotations=)` and `protect(annotations=)` accept `destructiveHint` and `openWorldHint`, which can only raise the effect (to `irreversible` / `external`). `readOnlyHint` never lowers anything, and annotations cannot escape `unknown_effect`.
- Session state: `protect(label=private|untrusted|public)`, `guard.mark()`, `guard.session_labels()`, `guard.reset_session()`. Once a run has read private or untrusted data, effects in `[session] taint_effects` need a human (`action = "ask"`) or are blocked (`"block"`). `unlabeled_result` sets the label of undeclared results. Off by default; the audit log records the labels.
- Effect tiers: declare a call's effect (`read`, `write`, `external`, `irreversible`) with `check_tool(..., effect=)` or `protect(effect=)`, and set `approval_effects`, `block_effects` and `unknown_effect` in the policy.
- `Decision.call_hash` and `Guard.matches()` bind an approval to the exact tool and arguments; the audit log records the hash and effect.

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
