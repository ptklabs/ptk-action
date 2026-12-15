# OWASP PTK Security Scan

> Use this Action only against applications you own or are explicitly authorized to test.

`ptklabs/ptk-action` runs the [`pentestkit`](https://www.npmjs.com/package/pentestkit)
CLI in a GitHub-hosted Linux browser session. It enables selected OWASP PTK
engines, waits for PTK to complete, writes normal scan artifacts, and can
produce SARIF for GitHub Code Scanning.

The Action is intentionally a thin wrapper. PTK engines, browser extensions,
framework adapters, and provider integrations remain in
[`ptklabs/ptk-agent`](https://github.com/ptklabs/ptk-agent).

## Supported runner

Version 1 supports `ubuntu-latest` with Chromium. The Action runs Chromium
under Xvfb because PTK Auto must load in a full extension-capable browser
context. Firefox and macOS/Windows Action runners are not claimed by v1.

## Quick start

Start your application before the PTK step. The Action does not build or start
the target for you.

```yaml
name: PTK Security Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6

      - name: Install and start the application
        run: |
          npm ci
          npm run start:test &
          for attempt in {1..60}; do
            if curl --fail --silent http://127.0.0.1:3000 >/dev/null; then
              exit 0
            fi
            sleep 1
          done
          exit 1

      - name: Run OWASP PTK
        id: ptk
        uses: ptklabs/ptk-action@v1
        with:
          target: http://127.0.0.1:3000
          engines: DAST,IAST,SAST,SCA
          fail-on: high

      - name: Upload PTK SARIF
        if: always() && steps.ptk.outputs.sarif-file != ''
        uses: github/codeql-action/upload-sarif@5595ccaf912efad79be6eef63a5619ff05969be3 # v4.37.6
        with:
          sarif_file: ${{ steps.ptk.outputs.sarif-file }}
          category: owasp-ptk

      - name: Upload PTK artifacts
        if: always()
        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7
        with:
          name: ptk-artifacts
          path: ${{ steps.ptk.outputs.output-dir }}
          if-no-files-found: error
```

Use a full commit SHA instead of `@v1` when your dependency policy requires an
immutable Action reference. The maintained `v1` tag follows compatible v1
releases.

## Inputs

| Input | Default | Purpose |
| --- | --- | --- |
| `target` | required | Authorized absolute HTTP or HTTPS target. Embedded URL credentials are rejected. |
| `engines` | `DAST` | Comma-separated `DAST`, `IAST`, `SAST`, and/or `SCA`. |
| `fail-on` | `none` | Return non-zero after artifacts are written for `critical`, `high`, `medium`, `low`, or `info`. |
| `sarif` | `true` | Produce a SARIF report. |
| `sarif-file` | `ptk-results.sarif` | SARIF path inside the workspace. Relative paths use `working-directory`. |
| `output-dir` | `.ptk/artifacts` | PTK artifact directory inside the workspace. |
| `working-directory` | `.` | Existing application directory inside the workspace. |
| `node-version` | `24` | Node.js version used by the Action. |
| `pentestkit-version` | `10.0.0` | Exact npm package version. Tags and ranges are rejected. |
| `pentestkit-package` | empty | Workspace-local `.tgz` used to validate an Agent package before npm publication. |
| `install-browsers` | `true` | Install Chromium and Linux browser dependencies through Playwright. |
| `extra-args` | empty | Reviewed `ptk-scan` macro, crawl, scenario, authentication, and provider-agent controls, one argument per line. |

The `pentestkit-package` input is mainly for PTK Agent CI and release
validation. Normal users should select an exact published version through
`pentestkit-version`.

### Native SAST coverage in `pentestkit@10.0.0`

In some automated browser journeys, native SAST collection can finish with
partial coverage even when findings export succeeds. Exported findings remain
available for review, but they do not establish complete SAST analysis. The
Action can return success in this case because the installed CLI's strict
requirements check the bridge, export and planned work; `fail-on` applies to
finding severity. CI jobs that require complete native coverage should inspect
`ptk-lifecycle.json` or `ptk-lifecycle-normalized.json` in the Action artifacts,
including `terminalEvidence.nativeCompletion` and the selected engine states.
See the [Agent 10.0.0 release notes](https://github.com/ptklabs/ptk-agent/blob/main/docs/npm/release-notes-10.0.0.md).

## Outputs

| Output | Purpose |
| --- | --- |
| `sarif-file` | Workspace-relative SARIF path; empty when `sarif` is disabled. |
| `output-dir` | Workspace-relative PTK artifact directory. |
| `pentestkit-version` | Version read from the installed package. |

SARIF upload remains explicit so each repository controls its own Code
Scanning permissions, category, retention, and fork policy.

GitHub Code Scanning maps findings to files in the checked-out repository and
rejects web URLs as physical SARIF locations. PTK keeps valid repository file
locations unchanged. Findings against browser-loaded scripts, HTTP endpoints,
and other runtime-only artifacts are mapped to the generated
`github-code-scanning-runtime-findings.txt` file inside `output-dir` (by
default `.ptk/artifacts`). The original target and script URLs remain in each
finding's message and SARIF properties, and the complete PTK scan artifacts
remain available in `output-dir`.

## Authentication and extra arguments

`extra-args` is parsed as data, never evaluated by a shell. Put one complete
argument on each line. The Action uses a fail-closed allowlist: newly added CLI
flags are rejected until their Action security and ownership impact is
reviewed.

Supported scan controls are:

- macro, authentication-macro, verification, profile, scenario and route-hint
  files contained inside `GITHUB_WORKSPACE`;
- optional `--macro-format`: `auto`, `ptk-flow`, `json`, `xml`, `zest`, `side`,
  or `chrome-recorder` (requires `--macro-file`);
- scenario continuation, persona selection, and environment-variable-based
  username/password references;
- explicit `--include-secrets` for authorized authenticated browser execution;
- route, depth, action, form, observation, browser-launch, and agent budgets;
- safe agent modes, `codex` or `opencode` provider/model selection, and agent
  success gating.

Direct `--username` and `--password` values are rejected; pass GitHub secrets
through named environment variables instead:

```yaml
- name: Run authenticated PTK scan
  uses: ptklabs/ptk-action@v1
  env:
    PTK_SCAN_USERNAME: ${{ secrets.PTK_SCAN_USERNAME }}
    PTK_SCAN_PASSWORD: ${{ secrets.PTK_SCAN_PASSWORD }}
  with:
    target: http://127.0.0.1:3000
    engines: DAST,IAST,SAST,SCA
    extra-args: |
      --username-env
      PTK_SCAN_USERNAME
      --password-env
      PTK_SCAN_PASSWORD
      --include-secrets
      --scenario
      test/ptk-login.md
```

The Action owns target, engines, browser, report paths, threshold behavior, and
strict PTK completion flags. It also forces site memory off so jobs do not
silently read or persist cross-run target state. Config replacement, custom
browser/extension/browser-profile paths (`--profile-dir`), output or lifecycle overrides, direct
credentials, aggressive/destructive modes, and unknown options fail before the
scan starts.

### Authentication profiles

Use `--profile-file` for an Agent crawl-data profile, and `--persona` to select
its persona. This is input data, not a persistent browser profile. It can supply
custom form values, security-question answers or TOTP configuration used by your
scenario. See the [authentication configuration guide](https://github.com/ptklabs/ptk-agent/blob/main/docs/npm/authenticated-scans.md)
for each authentication type and its supported profile fields.

For sensitive values, create the profile from GitHub secrets in a trusted job,
outside the scan artifact directory. For example, these steps provide a
`firstSchool` value referenced by your login scenario:

```yaml
- name: Prepare authentication profile
  env:
    PTK_SECURITY_ANSWER: ${{ secrets.PTK_SECURITY_ANSWER }}
  run: |
    node <<'NODE'
    const fs = require('node:fs');
    if (!process.env.PTK_SECURITY_ANSWER) throw new Error('Missing security answer');
    fs.mkdirSync('.ptk-private', { recursive: true, mode: 0o700 });
    fs.writeFileSync('.ptk-private/auth-profile.json', JSON.stringify({
      version: 'ptk-crawl-data-v1',
      activePersonaId: 'buyer',
      personas: [{ id: 'buyer', values: { firstSchool: process.env.PTK_SECURITY_ANSWER } }]
    }), { mode: 0o600 });
    NODE

- name: Run authenticated scan
  uses: ptklabs/ptk-action@v1
  env:
    PTK_SCAN_USERNAME: ${{ secrets.PTK_SCAN_USERNAME }}
    PTK_SCAN_PASSWORD: ${{ secrets.PTK_SCAN_PASSWORD }}
  with:
    target: http://127.0.0.1:3000
    extra-args: |
      --scenario
      test/ptk-login.json
      --profile-file
      .ptk-private/auth-profile.json
      --persona
      buyer
      --username-env
      PTK_SCAN_USERNAME
      --password-env
      PTK_SCAN_PASSWORD
      --include-secrets

- name: Remove authentication profile
  if: always()
  run: |
    node -e "require('node:fs').rmSync('.ptk-private/auth-profile.json', { force: true })"
```

The example uses the default working directory. Never commit, print, cache or
upload the generated profile; restrict artifact uploads to the scan output
directory. The Action passes the file path, not its contents, to the Agent.
Do not supply secrets to jobs executing untrusted pull-request code.

### Authentication macro followed by exploration

Use `--auth-macro-file` with `--auth-verification-file` for login followed by a
scenario, crawling or Agent exploration. Engines start before login, so login
steps participate in scanning. Failed verification blocks continuation.
The verification file must use the Agent's required authentication-verification
schema; it is not another recording.

```yaml
- name: Authenticate with a recording, then explore
  uses: ptklabs/ptk-action@v1
  env:
    PTK_MACRO_SECRET_USERNAME: ${{ secrets.PTK_SCAN_USERNAME }}
    PTK_MACRO_SECRET_PASSWORD: ${{ secrets.PTK_SCAN_PASSWORD }}
  with:
    target: http://127.0.0.1:3000
    engines: DAST,IAST,SAST,SCA
    extra-args: |
      --auth-macro-file
      test/login.ptk.json
      --auth-verification-file
      test/auth-verification.json
      --username-env
      PTK_MACRO_SECRET_USERNAME
      --include-secrets
      --scenario
      test/after-login.json
```

The recording must declare `USERNAME` and `PASSWORD` secret references for those
environment names. Environment variables do not replace recorded literals.
Omit `--scenario` to use normal crawling after verified login; provider controls
can also be supplied. Optional `--auth-macro-format` accepts the same formats as
`--macro-format`. Do not combine authentication macros with exclusive
`--macro-file`. Missing paired files and incompatible options fail before
package installation.

For complete recording and verification examples, see
[authentication macros](https://github.com/ptklabs/ptk-agent/blob/main/docs/npm/authenticated-scans.md#authentication-macro).

Pin `pentestkit-version` to the exact package version used by your workflow for
reproducible runs. Keep authentication profiles and recordings separate from
scan artifacts, and supply credentials through GitHub secrets.

## Recorded macro scans

Record a journey in Full PTK, export it, and pass the same file to the Action.
The installed Agent imports and replays it while the selected security engines
run. Macro mode is exclusive: Agent skips scenario, crawler and LLM expansion
when a macro is supplied, and reports conflicting journey selections in its
execution plan. The Action keeps its strict completion and report requirements.

```yaml
- name: Replay the recorded PTK journey
  id: ptk
  uses: ptklabs/ptk-action@v1
  env:
    PTK_MACRO_SECRET_PASSWORD: ${{ secrets.PTK_DEMO_PASSWORD }}
    PTK_MACRO_VAR_EMAIL: ${{ vars.PTK_DEMO_EMAIL }}
  with:
    target: http://127.0.0.1:3001/
    pentestkit-version: 10.0.0
    engines: DAST,IAST,SAST,SCA
    extra-args: |
      --macro-file
      test/juice-shop.ptk.json
```

Macro support requires both a macro-capable Agent CLI and the macro adapters in
its bundled Auto artifact. Use Action `v1.1.0` or the maintained `v1` tag and
select `pentestkit-version: 10.0.0` explicitly for macros. The workspace `.tgz`
input can validate a candidate package before release.

Paths are relative to `working-directory`; absolute paths are allowed only
inside `GITHUB_WORKSPACE`. Missing files, directories, duplicate options and
symlinks escaping the workspace are rejected. Auto-detection is the default;
add `--macro-format` only when an explicit import format is needed. Framework
code exports are not replay inputs.

Use the same exact target origin as the recording, including scheme, hostname
and port: `localhost` and `127.0.0.1` are different origins. Keep the target's
initial state consistent with the recorded journey.

The environment names above apply when the flow declares a secret variable
`PASSWORD` and a regular variable `EMAIL`. Setting an environment variable does
not replace a literal already recorded in the file. Remove recorded credentials
before putting a flow in the repository and use the flow's runtime references.
No extra username/password arguments are needed when the macro performs login.

See [the Juice Shop macro workflow](examples/juice-shop-macro.yml) for a complete
local-target CI example. The manually triggered live smoke workflow validates
crawler and macro rows separately. Its macro gate checks every replay step,
exclusive execution, scan/export drainage and findings from all four engines.

## Provider-assisted scans

PTK provider agents are supported in GitHub Actions; they are not disabled by
the Action safety boundary. Install and authenticate the matching `codex` or
`opencode` CLI in an earlier workflow step, then select it explicitly:

```yaml
- name: Run provider-assisted PTK scan
  uses: ptklabs/ptk-action@v1
  with:
    target: http://127.0.0.1:3000
    engines: DAST,IAST,SAST,SCA
    extra-args: |
      --agent-mode
      provider
      --agent-provider
      codex
      --agent-model
      your-approved-model
      --max-agent-turns
      3
      --max-provider-ms
      60000
      --require-agent-success
```

The Action does not install provider CLIs or accept provider API keys as Action
inputs. Supply provider authentication through that CLI's documented CI secret
environment, and do not expose provider secrets to workflows running untrusted
pull-request code. PTK keeps agent execution inside the same scan scope and
redacts replayable secrets from provider evidence, but prompts can still
contain application structure and security context; use only an approved
provider and data policy.

Agent modes remain safe by default. `--aggressive`,
`--allow-destructive-actions`, and destructive risk selection are deliberately
outside the v1 Action contract. Use the direct `pentestkit` CLI in a separately
controlled disposable environment when those behaviors are explicitly needed.

## Package acquisition

Published versions are installed by exact version from
`https://registry.npmjs.org/` using an isolated npm working directory and user
configuration. A scanned repository's `.npmrc` cannot redirect the
`pentestkit` package to a different registry. Enterprise mirrors are not an
implicit fallback in v1.

The optional workspace `.tgz` input is intended for PTK Agent package CI. Its
installed package name, CLI shape, path containment, and exact version must
match `pentestkit-version` before execution. npm lifecycle scripts remain
disabled for both acquisition modes.

## Workflow security

- Pin third-party Actions, including PTK, to full release commit SHAs when an
  immutable dependency is required.
- Do not combine `pull_request_target` with a checkout or execution of
  untrusted pull-request code.
- Give the job only the permissions it needs. SARIF upload needs
  `security-events: write`; ordinary artifact upload does not.
- Treat scan artifacts as security data and choose retention and access rules
  appropriate for the target.
- Provider-assisted scans must not expose CI secrets or unapproved application
  context to a third-party model provider.

## More information

- [OWASP Penetration Testing Kit](https://owasp.org/www-project-penetration-testing-kit/)
- [`pentestkit` on npm](https://www.npmjs.com/package/pentestkit)
- [PTK Agent automation documentation](https://github.com/ptklabs/ptk-agent/tree/main/docs/npm)
- [GitHub Actions integration guide](https://github.com/ptklabs/ptk-agent/blob/main/docs/npm/github-actions.md)

## License

OWASP PTK Security Scan is licensed under the
[GNU Affero General Public License v3.0](LICENSE.txt).
