#!/usr/bin/env bash
# Generate a code-signing key pair for release signing. Output goes to keys/
# (git-ignored). Nothing is printed that is secret; copy the files into GitHub
# repository secrets yourself (see the summary printed at the end).
#
# NOTE: the certificate is self-signed. It proves "same publisher as the
# published certificate", but Windows and Device Guard / WDAC will NOT trust it
# unless your organisation or the user adds the certificate as trusted.
# For broad trust use a certificate from a public CA instead; the workflow
# works unchanged with a CA-issued PFX.
set -euo pipefail

OUT=${KEYS_DIR:-keys}
SUBJECT=${CERT_SUBJECT:-/CN=r2tpm release signing/O=rust2tpm}
DAYS=${CERT_DAYS:-1095}

if [ -e "$OUT/signing.key" ] || [ -e "$OUT/signing.pfx" ]; then
  echo "refusing to overwrite existing keys in $OUT/ (move or delete them first)" >&2
  exit 1
fi
command -v openssl >/dev/null || { echo "openssl not found" >&2; exit 1; }

umask 077
mkdir -p "$OUT"

# Private key (RSA 3072) and self-signed code-signing certificate.
openssl genrsa -out "$OUT/signing.key" 3072 2>/dev/null
openssl req -new -x509 -sha256 -key "$OUT/signing.key" -days "$DAYS" \
  -subj "$SUBJECT" -out "$OUT/signing.crt" \
  -addext "keyUsage=critical,digitalSignature" \
  -addext "extendedKeyUsage=codeSigning" \
  -addext "basicConstraints=critical,CA:false"

# Random PFX password, kept in a file (never on a command line or in the environment of this script).
openssl rand -base64 24 | tr -d '\n' > "$OUT/pfx-password.pw"
PFX_ARGS=()
[ "${PKCS12_LEGACY:-0}" = 1 ] && PFX_ARGS+=(-legacy)
openssl pkcs12 -export "${PFX_ARGS[@]}" -inkey "$OUT/signing.key" -in "$OUT/signing.crt" \
  -name "r2tpm release signing" -passout "file:$OUT/pfx-password.pw" -out "$OUT/signing.pfx"

# Single-line base64 forms, which is what GitHub secrets want.
base64 -w0 "$OUT/signing.pfx" > "$OUT/WINDOWS_PFX_BASE64.txt"
base64 -w0 "$OUT/signing.key" > "$OUT/LINUX_SIGNING_KEY_BASE64.txt"
cp "$OUT/pfx-password.pw" "$OUT/WINDOWS_PFX_PASSWORD.txt"

FP=$(openssl x509 -in "$OUT/signing.crt" -noout -fingerprint -sha256)
cat <<MSG
Created in $OUT/ (git-ignored, mode 600):
  signing.key / signing.crt   private key and public certificate
  signing.pfx                 Windows Authenticode bundle
  pfx-password.pw             its password

Add these GitHub repository secrets (Settings > Secrets and variables > Actions):
  WINDOWS_PFX_BASE64      <- contents of $OUT/WINDOWS_PFX_BASE64.txt
  WINDOWS_PFX_PASSWORD    <- contents of $OUT/WINDOWS_PFX_PASSWORD.txt
  LINUX_SIGNING_KEY_BASE64 <- contents of $OUT/LINUX_SIGNING_KEY_BASE64.txt

Publish signing.crt (public) so users can verify. $FP
Back up $OUT/ somewhere safe and offline; delete the *.txt files after copying.
MSG
