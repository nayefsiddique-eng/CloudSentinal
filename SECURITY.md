# Security Policy — CLOUDSENTINEL

## Scope

This policy covers `CloudSentinal` (`https://github.com/nayefsiddique-eng/CloudSentinal`).

## Reporting a Vulnerability

Please report security issues privately via email to `nayefsiddique42@gmail.com` with reproduction steps.
Do not open public issues for unpatched security vulnerabilities or credential exposures.

## Operational Guidance

Use read-only `SecurityAudit` / `ViewOnlyAccess` IAM policies for scanning. Production mode refuses startup if `CLOUDSENTINEL_API_KEY` is missing or wildcard CORS (`*`) is paired with credentials.
