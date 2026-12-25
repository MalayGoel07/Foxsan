# Foxsan

Foxsan scans a Git repository for exposed credentials and common Python security issues. It includes a local dashboard for browsing findings, viewing an import graph, and opening finding locations in VS Code.

## Requirements

- Python 3.10 or newer
- Git
- Python packages: `fastapi` and `uvicorn`
- Node.js and npm are only needed to rebuild the Tailwind stylesheet

## Run the dashboard

Install the Python packages if needed, then start Foxsan:

```sh
python -m pip install fastapi uvicorn
python app.py
```

Open <http://127.0.0.1:5050>, paste the full path to a Git repository, and choose a scan mode:

- **Current files** scans tracked and untracked files that Git does not exclude.
- **Staged files** scans the staged versions that will be committed.
- **Git history** searches added lines in reachable commits and groups repeated findings by file, rule, and fingerprint.

Select a finding to focus its file in the explorer. Use **Open in VS Code** to open the file at the finding location when VS Code is installed and its `vscode://` links are enabled.

## Command line

Scan the current directory or a repository path:

```sh
python scan.py .
python scan.py /path/to/repository --staged
python scan.py /path/to/repository --history
```

Add `--json` for JSON output, `--graph` to write `graph.md`, or `--install-hook` to install a pre-commit hook in the selected repository:

```sh
python scan.py . --json
python scan.py . --graph
python scan.py . --install-hook
```

Foxsan exits with status `1` when it finds issues, `0` when it finds none, and `2` when the selected path is not a Git repository.

## Checks

Credential patterns include AWS, GitHub, Google, Stripe, OpenAI, GitLab, Slack, npm, Hugging Face, Telegram, private keys, database URLs, and hardcoded secrets. Add `foxsan: ignore` to a line to skip its regex findings. Placeholder-looking hardcoded secret values are skipped.

Python AST checks cover unsafe deserialization, weak cryptography, insecure random values used for secrets, hardcoded JWT secrets, unsafe CORS, requests without timeouts, possible path traversal, unsafe file uploads, open redirects, returned exception details, sensitive data in logs, unvalidated numeric conversions, unvalidated request fields, and request data passed as keyword arguments. They also flag dynamic `eval`/`exec`, SQL built from strings, and enabled `shell` or `debug` options.

Secret fingerprints use a random 32-byte key stored at `~/.foxsan_key`. The key is local to the machine, so fingerprints are useful for grouping findings on that machine and differ across machines. Keep the key private if you rely on consistent fingerprints.

## Tailwind stylesheet

The checked-in `static/style.css` is served by the dashboard. To rebuild it after changing `static/input.css` or Tailwind classes:

```sh
npm install
npx @tailwindcss/cli -i ./static/input.css -o ./static/style.css
```
