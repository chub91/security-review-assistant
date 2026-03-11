# Security Policy

## Sensitive Data Handling

This project is designed to use local credentials and local source documentation.

The following must never be committed to the repository:

- `creds.env`
- API keys
- password hashes used in active deployments
- local questionnaires
- internal policies
- SOC reports
- audit logs
- customer or vendor data

## Secrets Management

Secrets are loaded from a local `creds.env` file using `python-dotenv`.

Example variables:

- `OPENAI_API_KEY`
- `APP_USERNAME`
- `APP_PASSWORD_HASH`
- `APP_ADMIN_USERNAME`

A safe template file named `creds.example` is included for reference.

## Reporting Vulnerabilities

If you discover a vulnerability in this project, please report it privately and do not disclose it publicly before it is reviewed and remediated.