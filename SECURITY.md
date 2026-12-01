# Security policy

## Supported versions

Security fixes apply to the most recent Corsac release. Before you report a
problem that is already fixed, update to that release.

## Authorized use only

Corsac is for authorized security testing only. Use it only on systems you own or have explicit permission to test.
Unauthorized use may violate the law where you live. You are responsible
for the scope and the authorization of every run.

## Report a vulnerability

Use [GitHub Security Advisories](https://github.com/ahmmz/corsac/security/advisories/new)
to report a security issue. Do not open a public GitHub issue for an undisclosed
vulnerability.

Include this information in the report:

- The affected Corsac version.
- The operating system and architecture.
- The steps that reproduce the problem.
- The expected and actual results.
- The security impact.
- A proposed correction, where you have one.

Remove target data, credentials, private keys, and personal information from
the report. The private advisory holds the discussion and the status updates.

## Handle assessment data with care

Corsac keeps its state in a SQLite database and reads credentials from
wordlists and key files. Treat these as sensitive:

- Store the database and key files with restricted permissions.
- Corsac does not print passwords by default. Keep it that way in shared logs.
- Corsac does not encrypt the database, wordlists, or output files at rest.
- At the end of the engagement, remove the assessment data.

## Spray with care

Corsac sprays credentials across hosts, so a wrong setting can lock out
accounts or overload a target:

- Set `--concurrency` and the timeout flags to match the scope you agreed on.
- Use `--delay` to space out the authentication attempts on one host. This
  lowers the risk of account lockout.
- Corsac flags honeypot hosts. Review the honeypot findings before you trust a
  result.

## Public disclosure

Coordinate public disclosure through the private advisory. Do not publish
technical details before a fixed release is available.
