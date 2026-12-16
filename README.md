# Permission Lens — see what a plugin can touch before you install it

A plugin is code that runs with your permissions, and npm gives you a description, not a capability list. Permission Lens reads the shipped code statically and prints a capability card: files it reads or writes, environment keys it reads, hosts it calls, whether it starts processes or evaluates generated code — each with file and line evidence. The plugin is never executed.

## Install

```bash
dsh plugin --profile web add @liuhange/dsh-permit
```

Then just ask in plain language, or run the slash command:

- `/permit`  print the card for an installed package
- or ask in words and let the model pick the tool

## What it gives you

- Capability card with a weighted verdict (none / low / medium / high) and file:line evidence for every claim.
- Precision guards so the card does not cry wolf: a regex `.exec()` is not a child process, a `function truncate(` definition is not a file truncation.
- Local audit of what is already installed, plus a block list you can add to and check later.
- Each file:line counts once, so the score reflects code, not repetition.

## Tools the model can call

| Tool | What it does | Risk |
| --- | --- | --- |
| `permit_card` | capability card for one package name or directory | R0 read-only |
| `permit_audit` | what is already installed, with blocked packages flagged | R0 read-only |
| `permit_block` | add, remove or list blocked packages | R1 local write |

## Commands you can type

| Command | What it does |
| --- | --- |
| `/permit` | print the card for an installed package |
| `/permit-block` | manage the block list |

## What you actually see

```text
## dsh-explain@0.1.0

capability verdict: MEDIUM (weighted score 5)
static analysis of 35 files (152 KB of code); nothing was executed

capabilities:
- `files:write` — writes or deletes files (8)
- `env:read` — reads environment variables (20)
- `files:read` — reads files (30)
```

## Compatibility

- `dsh` >= 0.2.2-rc.5 < 0.3.0, tested on 0.2.2-rc.5. Node >= 20.
- Ships as a DSH bundle (`dsh.bundle.patch` + `cordis.patch.yml`), so `--dump-config` shows a `# == @liuhange/dsh-permit` layer.
- MIT. No account, no telemetry, no backend, and no API key of its own: it uses the model DSH already has.

## Safety and data

Static analysis only: it reads files and never executes the plugin under review. No network.

## Limits

Static analysis cannot see through dynamic dispatch: a host built from a variable, or code fetched at runtime, will not be listed. A low score means "nothing found in the shipped files", not "provably safe".

---

[中文说明](./README.zh.md)
