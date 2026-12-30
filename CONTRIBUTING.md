# Contributing to ps-agent-runner

기여를 환영합니다! / Contributions are welcome.

## Rules / 규칙

- **Never weaken the warnings or guardrails.** The README safety warnings at the very top, the DRY-RUN default, the always-block dangerous-command rules, and the isolation check before `-AcceptRisk` must remain intact. Do not describe the regex blocklist or isolation pre-checks as a sandbox or OS-level isolation.
- **Zero dependencies.** `ps_agent_runner.ps1` must stay compatible with PowerShell 5.1+ / 7+; `runner_guard.py` must run on Python 3.8+ standard library only. Keep the PowerShell-side fallback rules working when Python is absent.
- **Tests first.** Run the full suite before opening a PR:

  ```bash
  python3 -m unittest discover -s tests -v
  ```

  Add or update tests in `tests/test_guard.py` for any behaviour change. All 87 existing tests — including the README warning / MIT licence checks — must keep passing.
- **Docs stay bilingual.** Update both the Korean and English parts of `README.md` when you change flags, exit codes or rules.
- **No personal data.** Do not include names, phone numbers, emails, home paths, API keys or other private data in issues, examples, commits or tests.

## Flow

1. Fork and branch (`git checkout -b fix/short-description`).
2. Make the change and run the tests.
3. Open a PR describing **what** changed and **why**.
