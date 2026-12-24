# Security policy

r2tpm talks to TPM hardware. Please report vulnerabilities privately (GitHub
"Report a vulnerability" on the Security tab) instead of opening a public issue.
Include the version (`r2tpm --version`), platform, and steps to reproduce.

Scope examples: unsafe parsing of TPM responses, leaking secrets, writing files
with wrong permissions, destructive commands running without confirmation.

## Verifying releases

Each release has `SHA256SUMS`, a signature `SHA256SUMS.sig` and `signing-public.pem`:

    sha256sum -c SHA256SUMS
    openssl dgst -sha256 -verify signing-public.pem -signature SHA256SUMS.sig SHA256SUMS

The Windows exe is Authenticode-signed. The certificate is self-signed, so
Windows does not trust it by default; compare its fingerprint with the one
published in the release notes before adding it as trusted.
