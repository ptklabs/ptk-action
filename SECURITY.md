# Security Policy

Please report suspected vulnerabilities privately through the repository's
[GitHub security advisory form](https://github.com/ptklabs/ptk-action/security/advisories/new).
Do not include credentials, API keys, customer targets, or unredacted scan
artifacts in a public issue.

Supply application and provider credentials through the calling workflow's
environment. Custom authentication values may also be supplied in a protected
workspace profile generated from GitHub secrets. Pass only its path through
`--profile-file`; remove the file after the scan and exclude it from caches and
artifact uploads. Do not put secret values directly in Action inputs or
`extra-args`, and do not run secret-bearing workflows on untrusted pull-request code.
