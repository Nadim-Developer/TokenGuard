# TokenGuard RFC Process

Substantial architectural changes, new protocol adapters, database schema changes, or security boundary modifications go through an RFC before implementation.

1. Copy [0000-template.md](0000-template.md) to `docs/rfcs/NNNN-short-title.md`.
2. Open a Pull Request for maintainer & community review.
3. Explicitly evaluate security guarantees (`SecretVault`, CSRF, SSRF, privacy defaults) and backward compatibility.
