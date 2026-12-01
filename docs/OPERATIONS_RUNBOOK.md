# Sandbox operations

Requires Node 20+, C++20 compiler and GNU Make. Start with `npm start`; use `PORT` to change the listener. Inspect `/api/health` and server correlation IDs when diagnosing API failures.

The embedded database and demo identities are for a trusted development environment. Persisting sessions, provisioning real users, managed secrets, TLS termination, distributed rate limiting and production incident procedures require a separate deployment review. Do not treat this demonstration as a security certification.
