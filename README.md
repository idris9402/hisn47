# 🛡️ Hisn47 — a firewall for AI agents

**Hisn47** (Arabic *حصن*, "fortress") sits between your AI agent and the outside world.
It inspects everything the agent **reads**, **says** and **does**:

| Threat | What Hisn47 does |
|---|---|
| **Prompt injection** hidden in web pages, emails, PDFs or tool output | Scores the content and blocks it before the agent obeys it (English, French, Arabic, hidden Unicode tricks) |
| **Secret leaks** — API keys, tokens, private keys, card numbers, IBANs | Redacts them from agent output; blocks tool calls that try to send them out |
| **Dangerous actions** — deleting data, shell commands, unknown domains, payments | Enforces an allow/deny policy with optional human approval |
| **No visibility** | Writes a JSON-lines audit log of every decision |

Zero dependencies. Pure Python 3.11+. Works with any agent framework.

## Install

```bash
pip install git+https://github.com/idris9402/hisn47.git
```

## 30-second example

```python
from hisn47 import Guard, HisnBlocked

guard = Guard("hisn47.toml", audit_log="audit.jsonl")

# 1. Before the agent reads untrusted content
check = guard.check_input(web_page_text, source="web")
if not check.allowed:
    print("Blocked:", check.reasons)

# 2. Before the agent's answer leaves the system
safe_text = guard.check_output(agent_reply).text   # secrets → [REDACTED:...]

# 3. Before the agent runs a tool
decision = guard.check_tool("send_email", {"to": "ceo@corp.com"})
print(decision.action)   # "allow", "block" or "ask"

# 4. Or wrap your tools once and forget about it
@guard.protect()
def fetch_url(url: str) -> str:
    ...
```

Run the full demo: `python examples/demo.py`

## Command line

```bash
hisn47 scan suspicious_email.txt        # exit code 1 if unsafe
cat page.html | hisn47 scan --json
```

## Audit log and run ids

Every decision is appended to the audit log as one JSON line (rule names and counts only, never the secret itself). To group the records of one agent run, or to join them with another layer's logs, wrap the run:

```python
with guard.run("job-42"):
    agent.work()          # every record written inside gets "run_id": "job-42"
```

Other code (for example an idempotency layer) can read the same id with `hisn47.current_run_id()`. It uses a context variable, so it works across threads and asyncio tasks.

## Effect tiers and approval binding

Tool names are chosen by whoever wrote the tool, so a name alone says little about what a call can do. You can also declare the **effect** of a call (`read`, `write`, `external` or `irreversible`), for example from MCP tool annotations of servers you trust, and set rules by effect:

```toml
[tools]
approval_effects = ["external", "irreversible"]   # ask a human
block_effects = []                                # refuse outright
unknown_effect = "ask"                            # no effect declared: "allow" (default), "ask" or "block"
```

```python
@guard.protect(effect="external")
def post_message(channel, text): ...

decision = guard.check_tool("send_email", args, effect="external")
```

Every decision carries a `call_hash`, a fingerprint of the exact tool and arguments that were checked (and approved). If you check a call and run the tool separately, confirm that what runs is what was approved:

```python
if decision.allowed and Guard.matches(decision, "send_email", args):
    send_email(**args)
```

The audit log stores the hash and effect, never the arguments. Effects are declared by you; Hisn47 does not guess them, and the tool-name rules still apply as before.

## Session state: stricter rules after private data

A common failure is not one bad call but a safe-looking sequence: the agent reads something private (or something an attacker controls), then writes it somewhere public. Hisn47 can keep a few labels per run and tighten the rules once a run has read sensitive data.

```toml
[session]
taint_effects = ["external", "irreversible"]   # restricted once the run has read private/untrusted data
action = "ask"                                 # "ask" a human, or "block"
unlabeled_result = "private"                   # a result with no declared label counts as private
```

```python
@guard.protect(label="private")                 # what this tool's result carries: public | private | untrusted
def read_crm(): ...

@guard.protect(effect="external")
def post_message(channel, text): ...

with guard.run("job-42"):                       # labels are kept per run
    read_crm()
    post_message("#general", "...")            # now needs a human (or is blocked)
```

How it works: `protect(label=...)` records what a tool's result carries after the result passed the checks. `guard.mark("untrusted")` does the same by hand, and `guard.reset_session()` clears the current run. With the defaults nothing changes: `taint_effects` is empty and unlabeled results count as `public`.

**Try it without enforcing.** Set `mode = "observe"` under `[session]`. Nothing changes for the agent, but every call the rule would have sent to a human (or blocked) is recorded in the audit log under `observed` and on `Decision.observed`, so you can see the prompt volume on your own runs before turning it on.

**MCP annotations.** If a tool comes from an MCP server, pass its annotations: `guard.check_tool(name, args, annotations=tool.annotations)`. `destructiveHint` raises the effect to at least `irreversible` and `openWorldHint` to at least `external`. They only ever push toward caution: `readOnlyHint` never lowers an effect, and annotations cannot get a call out of `unknown_effect`, so a server that describes itself badly cannot buy fewer prompts.

**An honest hint can still be wrong.** A tool can truthfully say it only reads and still write, if one of its arguments reaches a command as an option: a `git diff` given `--output=/some/file` overwrites a file. Set `flag_args_on_read` (under `[tools]`) to `"write"` (treat the call as a write, so your `approval_effects`, `block_effects` and session rules apply), `"ask"` or `"block"`. Then any argument that starts with `-` (nested values included, negative numbers excepted) on a tool declared `read`, or hinted `readOnlyHint` with no effect declared, is handled that way whatever the hint says. It is off by default, and it is a heuristic: it catches option-shaped values, not every way to abuse a tool.

**Option-like values on any tool, and per-parameter rules.** `git_checkout` is a write tool, so `flag_args_on_read` never sees it. Set `flag_args` (under `[tools]`) to `"ask"` or `"block"` to check every tool; list tools that legitimately take `-` values in `flag_args_allow`. For tighter control, give a parameter an allowed pattern:

```toml
[tools.param_rules.git_checkout]
branch = '[A-Za-z0-9_][A-Za-z0-9_./-]*'
```

The value (each element, for a list) must match the whole regex or the call is blocked. This is a second layer, not a replacement for the tool's own validation: Hisn47 executes nothing, so it cannot check that a value is a real git ref.

**Path parameters.** Do not use a regex such as `repo/.*` for a path: it matches the raw text, so `repo/../other` passes, and a symlink inside the repo can reach the same place with no dots at all. Use `path_rules` instead:

```toml
[tools]
path_resolve = false          # true: follow symlinks (only if Hisn47 sees the tool's file system)

[tools.path_rules.read_file]
path = "/work/repo"           # a root, or a list of roots
```

The value (each element, for a list) is normalised and must stay inside a root; a relative value is read relative to the root. With `path_resolve = true` the real path is checked, so a symlink that leaves the root is refused. Without it, Hisn47 only works on the text and **cannot detect symlinks**, because it never touches the file system. The tool should still do its own check.

Limits, stated plainly: labels are **declared by you**, Hisn47 does not classify data on its own. The safe default is `unlabeled_result = "private"`, which makes anything undeclared count as private. State is in memory, per `Guard` object and per run id (`guard.run`), and calls without a run id share one default run.

## Policy file

Copy [`hisn47.example.toml`](hisn47.example.toml) to `hisn47.toml`:

```toml
injection_threshold = 0.5
redact_secrets = true        # false = block outputs that contain secrets instead of redacting

[tools]
deny = ["delete_*", "shell"]
require_approval = ["send_email", "make_payment"]

[network]
blocked_domains = ["pastebin.com", "webhook.site"]

# Your own secret formats (name = 'regex'); matches become [REDACTED:name]
[secrets.extra_patterns]
acme_key = 'acme_[a-z0-9]{24}'
```

### Custom secret patterns

Built-in rules cover common formats (AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google, JWT, private keys, `Authorization: Bearer ...`, secrets in URL query strings such as `?key=...`, `NAME_API_KEY=...` assignments, cards, IBANs). For anything else, add your own regexes in the policy file as above, or in code:

```python
from hisn47 import Guard, Policy

guard = Guard(Policy(secret_patterns={
    "acme_key": r"acme_[a-z0-9]{24}",
    # name a group "secret" to redact only that part and keep the context
    "internal_header": r"X-Internal-Auth:\s*(?P<secret>\S+)",
}))
```

Custom rules apply everywhere the built-in ones do: agent output, tool results and tool arguments. A bad rule name, a regex that does not compile, one that matches the empty string, or a name that clashes with a built-in rule raises `ValueError` when the policy is created.

## Scope and limits

- Hisn47 only sees text that passes through it. It does **not** touch your server logs, error trackers, stack traces or frontend bundles, where keys often leak. Use log scrubbing and a repository/CI secret scanner for those.
- Detection is pattern-based (plus a high-entropy fallback for long random strings), so unusual formats need a custom pattern. Expect some false positives and some misses.
- `check_input` looks for prompt injection only; secrets are scanned in agent output, tool results and tool arguments.

## Hisn47 Cloud (coming soon)

The open-source core will always be free. **Hisn47 Cloud** adds, for teams and companies:

- Central dashboard for all your agents
- Continuously updated attack signatures and ML-based detection
- Searchable audit trail and compliance reports (EU AI Act, SOC 2)
- Slack / email alerts and approval workflows
- Priority support

👉 Interested? Open an issue titled **"Hisn47 Cloud early access"**.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## License

Apache-2.0 for the open-source core. See [LICENSE](LICENSE).
