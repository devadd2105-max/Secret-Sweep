# Secret-Sweep report

Scanned 40 files: **15 high**, 2 medium, 1 low.

| Severity | What | Where | Line (redacted) | ATT&CK |
|---|---|---|---|---|
| high | GitLab token | `src/mod03.ts:64` | `GITLAB_TOKEN=glpa************0G` | T1552.001 |
| high | AWS secret access key | `src/mod06.md:43` | `aws_secret_access_key = /x+S************Pv` | T1552.001 |
| high | AWS access key ID | `src/mod08.py:34` | `AWS_ACCESS_KEY_ID = "AKIA************AH"` | T1552.001 |
| high | GitHub token | `src/mod10.json:17` | `token: ghp_************Hl` | T1552.001 |
| high | AWS access key ID | `src/mod15.ts:18` | `AWS_ACCESS_KEY_ID = "AKIA************09"` | T1552.001 |
| high | GitHub token | `src/mod16.py:10` | `token: ghp_************zJ` | T1552.001 |
| high | Private key | `src/mod18.md:25` | `-----BEGIN RSA PRIVATE KEY-----` | T1552.004 |
| high | Slack webhook | `src/mod19.yml:55` | `WEBHOOK = "http************yt"` | T1552.001 |
| high | GitHub token | `src/mod20.md:15` | `token: ghp_************CH` | T1552.001 |
| high | Google API key | `src/mod22.md:27` | `const key = "AIza************HD";` | T1552.001 |
| high | GitHub token | `src/mod25.json:28` | `token: ghp_************aE` | T1552.001 |
| high | AWS access key ID | `src/mod26.md:5` | `AWS_ACCESS_KEY_ID = "AKIA************HV"` | T1552.001 |
| high | AWS secret access key | `src/mod31.yml:7` | `aws_secret_access_key = zMjo************SO` | T1552.001 |
| high | Slack token | `src/mod33.sh:34` | `slack = "xoxb************YM"` | T1552.001 |
| high | Private key | `src/mod36.js:15` | `-----BEGIN RSA PRIVATE KEY-----` | T1552.004 |
| medium | Hard-coded password or key | `src/mod11.ts:58` | `db_password = "S24R*****2&"` | T1552.001 |
| medium | JSON Web Token | `src/mod24.yml:34` | `auth = "eyJA************dv"` | T1552.001 |
| low | AWS access key ID | `src/mod33.sh:17` | `AWS_ACCESS_KEY_ID = "AKIA************LE"   # from the AWS docs` | T1552.001 |
