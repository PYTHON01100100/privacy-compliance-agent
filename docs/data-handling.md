# Data handling

What the tool does with the code, documents and data it inspects (version 0.1.0). Each statement below is
covered by a test in `tests/test_protection.py` unless marked otherwise.

- **Local only.** The core makes no network connections (`test_audit_makes_no_network_connections`
  blocks sockets during a full audit). There is no model-assisted analysis in this version;
  `model_assisted` in the report is always empty and `tool.external_calls` is `false`.
- **No execution.** Target code is parsed with `ast`, never imported or run
  (`test_target_code_is_never_executed`). Terraform is parsed as text; `terraform` is never invoked.
- **Bounded reading.** Size, count and total-byte limits; binary files skipped; symlinks not followed;
  default exclusions including `ref/` and the report output directory.
- **Credential files are not opened** (`.env`, keys, `*.tfstate`, ...). Only their presence is reported.
- **Masking.** Personal-data matches are masked at detection time (first 2 and last 2 characters kept,
  values of 8 characters or fewer fully masked). Secrets are reported by type and `file:line` only.
  Code snippets, report text, CI summaries, annotations and error messages pass through a masking
  filter for emails, long digit runs, IBAN-like strings, Chinese ID shapes, IPv4 addresses and common key formats.
  Before JSON, Markdown, or split reports are produced, the same protection is applied recursively to
  public string values, including scope declarations and structured evidence attributes; identifiers,
  enums and evidence references remain unchanged.
- **Minimum evidence.** Per-file counts and at most two masked samples per type; one source line
  (masked, truncated to 160 characters) per code evidence item.
- **Error paths.** CLI errors print a masked message without file content; tracebacks are suppressed
  unless `PRIVACY_AGENT_DEBUG` is set (do not set it on real data).
- **Git history (opt-in).** `--git-history N` runs `git log -p` on the scanned folder with external diff, textconv, fsmonitor and system configuration disabled (tested against a repository whose config tries to run a program). Values found in history are masked like any other evidence.
- **Skill installation.** `privacy-agent skills install` only copies the bundled `SKILL.md` folders into the chosen agent folder; it downloads nothing and edits no agent configuration.
- **Retention of outputs.** The tool writes only to the `--out` directory (and `--out` files of
  `patch`/`draft`). Patch validation uses a temporary directory that is deleted automatically.
  Delete the output directory when it is no longer needed; it contains masked evidence and file paths.

## Limits of masking

Masking is pattern-based. It can miss names, free-text addresses, unusual identifier formats, secrets
without a known prefix, and personal data embedded in identifiers or paths. Short values may be
over-masked. Review reports before sharing them, and prefer running the tool on code and synthetic data
rather than production data.

## Untrusted input

Repository text and documents are treated as data. The CLI does not interpret instructions found in
them. The agent skill (`skills/privacy-audit/SKILL.md`) tells the agent to do the same and to label any
explanation it adds as model-generated.

## Future external analysis

Any external model analysis or runtime probing would have to be an explicit opt-in with documented
data handling. None exists in this version.
