<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Secret-Sweep: leaked keys found before attackers do" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Secret-Sweep/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Secret-Sweep/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Secret-Sweep

Secret-Sweep finds passwords, API keys and tokens left in code, config files and Git history. A key pushed to a repository is one of the easiest ways in for an attacker (MITRE ATT&CK [T1552.001](https://attack.mitre.org/techniques/T1552/001/), Unsecured Credentials: Credentials In Files, and [T1552.004](https://attack.mitre.org/techniques/T1552/004/) for private keys), and deleting the line later does not help, because every old version stays in the history. Secret-Sweep reads both the files as they are now and every commit, redacts whatever it finds, and says what to do. Python 3.10+ with no other packages.

It is the **code** layer of a defence-in-depth set: each tool covers one layer on its own and writes the same alert format (`defence-alert/1`), so a hub can join them.

## How it works

1. **Known formats.** 16 rules match the exact shape of keys from AWS, GitHub, GitLab, Slack, Google, Stripe, npm, OpenAI, Anthropic, Telegram and Discord, plus private-key files, JSON Web Tokens and passwords inside URLs. JSON Web Tokens are reported as **medium** and the rest as **high**.
2. **Passwords by name.** A value assigned to something called `password`, `secret`, `api_key` or similar is reported as **medium** when it is random enough (Shannon entropy of at least 2.5 bits per character) to be a real password. In program code the value must be in quotes. In config files (`.env`, `.ini`, `.yml`, `.toml`, `.sh` and similar) an unquoted value also counts if it mixes letters and digits.
3. **Quieting the usual false alarms.** Placeholders (`changeme`, `<YOUR_API_KEY>`, `xxxx`), reads from the environment or a vault, checksums, stored password hashes (bcrypt, argon2), the AWS documentation example keys, and variables that only *name* a secret (`password_field`, `secret_name`) are skipped or lowered to **low**.
4. **Secret files.** `.env`, `id_rsa`, `.npmrc`, `.pypirc`, `.git-credentials` and similar are flagged by name, because they should not be committed at all. Templates ending in `.example`, `.sample` or `.template` are not flagged by name, but their contents are still scanned.

## Try it

```bash
python -m secretsweep simulate practice --seed 7      # a practice project with made-up planted secrets
python -m secretsweep scan practice                   # text report; exit code 1 if anything high is found
python -m secretsweep scan . --git                    # this folder and every commit in its history
python -m secretsweep scan practice --format html > report.html
python -m secretsweep scan practice --format alerts   # one defence-alert/1 JSON line per finding
python -m secretsweep evaluate heldout
python -m secretsweep hard
python -m unittest discover -s tests
```

To stop a secret before it is committed, put this in `.git/hooks/pre-commit`:

```bash
#!/bin/sh
python -m secretsweep scan . --fail-on high --format text || { echo "Secret-Sweep found a secret. Commit stopped."; exit 1; }
```

`--fail-on` also makes it work as a CI step. A path that does not exist, or `--git` on a folder that is not a Git repository, is an error (exit code 2), not a clean result.

## Results

Practice projects are made by `simulate.py`: 40 files of Python, JavaScript, YAML, JSON and Markdown each, with secrets of 13 kinds planted at random and 18 kinds of decoy that look like secrets but are not (hashes, IDs, data URLs, placeholders, lookups). Every planted value is random characters in the right shape, made fresh at run time, so none is real. Seeds 1 to 20 were used while writing the rules; seeds 101 to 200 were held out and run once at the end.

| Practice projects | Secrets found (medium or high) | False alarms (medium or high) |
|---|---|---|
| Dev, 20 projects | 292 of 292 | 0 |
| Held-out, 100 projects | 1,434 of 1,434 | 0 |

The practice decoys were written by the same person as the rules, so those numbers are an upper bound. Real code is the harder test:

| Real code, no secrets planted | Files | High | Medium | Low |
|---|---|---|---|---|
| Python 3.13 standard library | 602 | 0 | 1 | 3 |
| 29 of my own repositories, files and all 36 commits | 642 | 0 | 5 | 2 |

The one medium in the standard library is an example password in a `urllib` docstring. All five in my own repositories are the deliberately weak practice passwords in [Flag-Lab](https://github.com/devadd2105-max/Flag-Lab)'s simulated login, which are meant to be found. A first version flagged 102 decoys on the dev projects (variables like `password_field = "password_input"`); the rule that skips names of secrets fixed that before the held-out run.

3,000 damaged lines and a 100,000-character line ran with 0 errors. A sample report is in [reports/](reports/).

## Honest limits

`python -m secretsweep hard` runs cases built to break it:

| Case | Real secret? | Secret-Sweep said | Right? |
|---|---|---|---|
| Key split into two strings | yes | nothing | no |
| Key stored base64-encoded | yes | nothing | no |
| Password in a variable with no telling name | yes | nothing | no |
| Short password (under 8 characters) | yes | nothing | no |
| Password made of plain words | yes | low | no |
| Token in a comment | yes | high | yes |
| bcrypt hash of a password (not the password) | no | nothing | yes |
| Random-looking test fixture | no | nothing | yes |
| Long random cache key named "secret" | no | medium | no |

- It reads text only. Secrets inside images, PDFs, compiled files, notebooks' binary outputs or files over 5 MB are not read.
- An unquoted password is only looked for in config files, and only if it has both letters and digits.
- It cannot tell whether a key still works. Checking would mean sending it to the service, which it never does.
- It finds secrets someone left by mistake. It is not built to find ones hidden on purpose.
- With `--git` it reads up to 2,000 commits. A secret that was pushed and then removed must still be revoked, because anyone may have copied it in between.

**A finding is a lead to check, not proof. A clean report does not mean there are no secrets.**

## Safety

Secret-Sweep only reads files. It never sends anything anywhere and never tries a key. Every report and alert shows the secrets it matches redacted (at most the first 4 and last 2 characters; only the first character of values of 8 or fewer). A private key is shown only by its header line. The planted secrets in the practice projects and tests are random characters made at run time, and no real key is stored in this repository.
