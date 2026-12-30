# Foxsan

Foxsan scans a Git repository for exposed credentials and common Python security issues. It includes a local dashboard for browsing findings and viewing an import graph.

## Requirements

- Python 3.10 or newer
- Git
- Python packages: `fastapi` and `uvicorn`
- Node.js and npm are only needed to rebuild the Tailwind stylesheet

## Run the dashboard

Install the Python packages if needed, then start Foxsan:

```sh
python -m pip install fastapi uvicorn
python -m app.app
```

Open <http://127.0.0.1:5050>, paste the full path to a Git repository, and choose a scan mode:

- **Current files** scans tracked and untracked files that Git does not exclude.
- **Staged files** scans the staged versions that will be committed.
- **Git history** searches added lines in reachable commits and groups repeated findings by file, rule, and fingerprint.

Syntax checks are off by default. Turn on **Syntax check** in the dashboard to fetch the project's supported language and config file types, then run syntax checks as part of the scan. Git history scans show detected file types but do not run syntax checks against historical revisions.

Select a finding to focus its file in the explorer.

## Command line

Scan the current directory or a repository path:

```sh
python -m system.scan .
python -m system.scan /path/to/repository --staged
python -m system.scan /path/to/repository --history
python -m system.scan /path/to/repository --syntax
```

Add `--json` for JSON output, `--graph` to write `graph.md`, or `--install-hook` to install a pre-commit hook in the selected repository:

```sh
python -m system.scan . --json
python -m system.scan . --graph
python -m system.scan . --install-hook
python -m system.scan . --syntax --json
```

Foxsan exits with status `1` when it finds issues, `0` when it finds none, and `2` when the selected path is not a Git repository.

## Checks

Credential patterns include AWS, GitHub, Google, Stripe, OpenAI, GitLab, Slack, npm, Hugging Face, Telegram, private keys, database URLs, and hardcoded secrets. Add `foxsan: ignore` to a line to skip its regex findings. Placeholder-looking hardcoded secret values are skipped.

Python AST checks cover unsafe deserialization, weak cryptography, insecure random values used for secrets, hardcoded JWT secrets, unsafe CORS, requests without timeouts, possible path traversal, unsafe file uploads, open redirects, returned exception details, sensitive data in logs, unvalidated numeric conversions, unvalidated request fields, and request data passed as keyword arguments. They also flag dynamic `eval`/`exec`, SQL built from strings, and enabled `shell` or `debug` options.

Optional syntax checks cover Python, JSON, YAML, JavaScript, JSX, TypeScript, HTML, CSS, and C/C++ when the needed validators are installed. Use `--syntax` with the command-line scanner to enable them.

Secret fingerprints use a random 32-byte key stored at `~/.foxsan_key`. The key is local to the machine, so fingerprints are useful for grouping findings on that machine and differ across machines. Keep the key private if you rely on consistent fingerprints.

## Tailwind stylesheet

The checked-in `static/style.css` is served by the dashboard. To rebuild it after changing `static/input.css` or Tailwind classes:

```sh
npm install
npx @tailwindcss/cli -i ./static/input.css -o ./static/style.css
```
