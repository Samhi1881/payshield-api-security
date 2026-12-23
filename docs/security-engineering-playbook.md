# Security Engineering Playbook

This guide turns the internship's broader security topics into safe, repeatable learning exercises for PayShield. Exercises must stay on localhost or systems you own and are authorized to assess.

## 1. Secure transport and encryption
- **In transit:** use HTTPS/TLS for any deployment beyond loopback. Validate certificates; never disable certificate verification to make a test pass. TLS protects data in transit, not data after it reaches the server.
- **At rest:** protect the SQLite database and backups with operating-system permissions and disk encryption. For a production architecture, use managed database encryption and managed key services. Do not invent a custom encryption scheme.
- **Passwords:** PayShield uses scrypt password hashing. Password hashing is intentionally one-way and is not the same as encrypting a password.
- **Integrity:** HMAC signatures authenticate token contents using a shared secret. Keep the signing key out of source control and rotate it using a documented procedure.

## 2. Networking and HTTP exercise
Using only http://127.0.0.1:8000:
1. Inspect request method, path, status code, headers and content type in browser developer tools.
2. Compare unauthenticated and authenticated responses for a protected transaction endpoint.
3. Observe 401, 403, 404, 429 and Retry-After behavior where applicable.
4. Confirm security headers on /health before and after the controlled lab simulation.
5. Record which headers are present and explain their purpose; do not send requests to public targets.

## 3. Linux and operating-system fundamentals
Practice in a disposable local Linux VM or WSL environment:
- Inspect processes and listening sockets (ps, ss -lntp).
- Review file ownership and permissions (ls -l, chmod on your own lab files).
- Run the app as a non-root user.
- Keep secrets in environment variables or a local secret store, not in Git.
- Review application logs and understand process exit codes.
- Apply OS updates and minimize installed services.

Equivalent Windows concepts include Task Manager, Get-NetTCPConnection, file ACLs and Windows Defender Firewall.

## 4. Authorized tool exercises
- **Burp Suite Community:** configure the browser proxy for the local app, inspect requests, change a synthetic transaction ID, and observe authorization behavior. Do not proxy or test accounts or sites you do not own.
- **Wireshark:** capture loopback traffic only; identify HTTP methods, status codes and headers. Do not capture other users' traffic or credentials.
- **Nmap:** only if needed, scan the loopback host and the single port used by this app. Avoid broad subnet or public-IP scans.
- **OWASP ZAP:** an optional baseline scan may be run against the local app only after confirming the target is 127.0.0.1.

These tools are optional external exercises; PayShield does not bundle or automatically run them.

## 5. Cloud security design exercise (not deployed)
For a future cloud deployment, document and review:
- Private networking and minimal ingress rules.
- TLS termination and secure certificate lifecycle.
- Managed secrets and key rotation; no secrets in images or repositories.
- Least-privilege workload identity and database permissions.
- Centralized, access-controlled logs with retention and alerting.
- Dependency and container image scanning.
- Backups, restore tests, availability objectives and incident response.
- Separate development, test and production environments.

PayShield currently has no cloud deployment. Do not describe this checklist as implemented cloud controls.

## 6. Secure design review template
For each feature, record: business purpose; data handled; trust boundaries; actors and privileges; abuse cases; security requirements; validation and authorization checks; logging; failure behavior; test evidence; residual risk; owner and follow-up date.

## 7. Evidence expected in a portfolio
- A threat model with assumptions and residual risks.
- OWASP API mapping with tested controls and known gaps.
- Test output from the local project.
- A short Burp/Wireshark/Nmap lab report using localhost only, if you complete those optional exercises.
- A cloud architecture review, clearly labeled as a design exercise rather than a deployed system.
