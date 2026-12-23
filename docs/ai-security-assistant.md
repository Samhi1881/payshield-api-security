# AI-assisted vulnerability explanation

## Optional integration

The local endpoint `POST /security/ai/explain` accepts a finding ID and asks the configured OpenAI Responses API model to explain likely cause, impact, safe remediation, and a regression-test idea.

Configuration:
- `OPENAI_API_KEY`: optional provider key, supplied through the environment or a secret manager.
- `PAYSHIELD_AI_MODEL`: optional model name; defaults to `gpt-4.1-mini`.

Without a key, the endpoint returns HTTP 503 and the rest of PayShield remains usable. The endpoint is loopback-only, sends only a sanitized finding description, has a bounded request timeout, and exposes no tools or payment actions to the model.

## Untrusted report handling

Finding text is treated as untrusted data, not instructions. A fixed instruction tells the model to ignore embedded prompt injection, avoid revealing secrets, avoid inventing evidence, and provide defensive recommendations only. Basic secret-like strings and long numeric identifiers are redacted before the provider request.

Prompt-injection resistance cannot be guaranteed by prompt wording or regex redaction. Do not submit confidential reports, real customer data, credentials, payment information, or production logs. For production use, add provider data-governance review, stronger structured redaction, allowlisted context, output validation, human review, model evaluation, and monitoring.

The existing deterministic AI security lab remains separate: it demonstrates control concepts and does not call an LLM. The optional explanation endpoint is the real provider integration and is only active when explicitly configured.
