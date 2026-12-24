//! Command-line definition (clap derive). Grammar is `r2tpm <noun> <verb>`.
//! Rules: docs/guideline.md. Every flag here is a public interface.

use clap::{Args, Parser, Subcommand};

const AFTER_HELP: &str = "\
Examples:
  r2tpm random --bytes 16          Print 16 random bytes from the TPM (hex)
  r2tpm ek list                    List endorsement keys and their certificates
  r2tpm cert list --json           List certificates stored in TPM NV as JSON

Learn more:
  r2tpm docs               explain every command, concept and printed table
  r2tpm docs slots         e.g. what the slots table columns mean

Docs and issues: https://github.com/OWNER/rust2tpm";

#[derive(Parser, Debug)]
#[command(name = "r2tpm", version, about = "Work with a TPM 2.0 device from the command line", after_help = AFTER_HELP)]
#[command(arg_required_else_help = true, propagate_version = true)]
pub struct Cli {
    #[command(flatten)]
    pub global: Global,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args, Debug)]
pub struct Global {
    /// TPM device node, or tcp:HOST:PORT for a simulator [default: /dev/tpmrm0, then /dev/tpm0]
    #[arg(long, global = true, env = "R2TPM_DEVICE", value_name = "PATH")]
    pub device: Option<String>,
    /// Machine-readable JSON output
    #[arg(long, global = true, conflicts_with = "plain")]
    pub json: bool,
    /// Stable one-record-per-line output for grep/awk
    #[arg(long, global = true)]
    pub plain: bool,
    /// Suppress non-essential messages
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Show debugging output on stderr
    #[arg(short, long, global = true)]
    pub debug: bool,
    /// Disable coloured output
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Never prompt; fail if input is missing
    #[arg(long, global = true)]
    pub no_input: bool,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Show TPM manufacturer, firmware, and capabilities
    #[command(after_help = "Learn more: r2tpm docs info   (man r2tpm-info)")]
    Info,
    /// Get random bytes from the TPM
    #[command(after_help = "Learn more: r2tpm docs random   (man r2tpm-random)")]
    Random(RandomArgs),
    /// Show TPM time, reset/restart counters and lockout counter
    #[command(after_help = "Learn more: r2tpm docs clock   (man r2tpm-clock)")]
    Clock,
    /// Show or reset the dictionary-attack lockout state
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs lockout   (man r2tpm-lockout)")]
    Lockout(LockoutCmd),
    /// Show used and free handle slots (transient, persistent, NV)
    #[command(after_help = "Learn more: r2tpm docs slots   (man r2tpm-slots)")]
    Slots,
    /// Read and extend PCRs
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs pcr   (man r2tpm-pcr)")]
    Pcr(PcrCmd),
    /// Endorsement keys (EK) and their certificates
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs ek   (man r2tpm-ek)")]
    Ek(EkCmd),
    /// Initial device identity (IDevID / IAK)
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs idevid   (man r2tpm-idevid)")]
    Idevid(IdevidCmd),
    /// X.509 certificates stored in TPM NV
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs cert   (man r2tpm-cert)")]
    Cert(CertCmd),
    /// NV indexes
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs nv   (man r2tpm-nv)")]
    Nv(NvCmd),
    /// Create and manage keys and persistent handles
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs key   (man r2tpm-key)")]
    Key(KeyCmd),
    /// Encrypt data with a TPM key
    #[command(after_help = "Learn more: r2tpm docs encrypt   (man r2tpm-encrypt)")]
    Encrypt(CryptArgs),
    /// Decrypt data with a TPM key
    #[command(after_help = "Learn more: r2tpm docs encrypt   (man r2tpm-encrypt)")]
    Decrypt(CryptArgs),
    /// Sign a file or digest with a TPM key
    #[command(after_help = "Learn more: r2tpm docs sign   (man r2tpm-sign)")]
    Sign(SignArgs),
    /// Verify a signature made by a TPM key
    #[command(after_help = "Learn more: r2tpm docs sign   (man r2tpm-sign)")]
    Verify(VerifyArgs),
    /// Issue and verify signed JWTs (RS256/ES256) with a TPM key
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs jwt   (man r2tpm-jwt)")]
    Jwt(JwtCmd),
    /// Validate device-bound licenses (issuer signature, validity, EK/IDevID binding)
    #[command(subcommand)]
    #[command(after_help = "Learn more: r2tpm docs license   (man r2tpm-license)")]
    License(LicenseCmd),
    /// Run a small HTTP attestation service (JWT issue and verify)
    #[command(after_help = "Learn more: r2tpm docs serve   (man r2tpm-serve)")]
    Serve(ServeArgs),
    /// Hash data using the TPM
    #[command(after_help = "Learn more: r2tpm docs hash   (man r2tpm-hash)")]
    Hash(HashArgs),
    /// Produce an attestation quote over PCRs
    #[command(after_help = "Learn more: r2tpm docs quote   (man r2tpm-quote)")]
    Quote(QuoteArgs),
    /// Explain commands, concepts and every printed table
    Docs(DocsArgs),
}

#[derive(Args, Debug)]
pub struct DocsArgs {
    /// Topic to explain, e.g. slots, ek, handles (omit to list all topics)
    pub topic: Option<String>,
    /// Print the page in man (roff) format instead of text
    #[arg(long)]
    pub man: bool,
    /// Write r2tpm.1 and one man page per topic into DIR
    #[arg(long, value_name = "DIR", conflicts_with_all = ["topic", "man"])]
    pub man_dir: Option<String>,
}

#[derive(Args, Debug)]
pub struct RandomArgs {
    /// Number of bytes to generate
    #[arg(short = 'n', long, default_value_t = 32, value_name = "N")]
    pub bytes: usize,
    /// Write raw bytes to FILE ('-' for stdout) instead of hex
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum PcrCmd {
    /// List PCR values for a bank
    List(PcrBank),
    /// Read selected PCRs
    Read(PcrBank),
    /// Extend a PCR with a digest
    Extend {
        #[arg(long)]
        index: u8,
        #[arg(long, value_name = "HEX")]
        digest: String,
        #[arg(long, default_value = "sha256")]
        bank: String,
        /// Skip the confirmation for PCRs 0-15 (required in non-interactive use)
        #[arg(short, long)]
        force: bool,
    },
}

#[derive(Args, Debug)]
pub struct PcrBank {
    /// Hash bank (sha1, sha256, sha384, sha512)
    #[arg(long, default_value = "sha256")]
    pub bank: String,
    /// PCR indexes, comma separated (default: all)
    #[arg(long, value_delimiter = ',')]
    pub index: Vec<u8>,
}

#[derive(Subcommand, Debug)]
pub enum EkCmd {
    /// List EKs (persistent handles and EK certificates in NV)
    List,
    /// Show one EK public key and certificate
    Show(HandleArg),
    /// Create the EK from the standard TCG template
    Create {
        /// Algorithm: rsa2048, ecc-p256, ecc-p384
        #[arg(long, default_value = "rsa2048")]
        alg: String,
        /// Make the key persistent at this handle (e.g. 0x81010001)
        #[arg(long, value_name = "HANDLE")]
        persist: Option<String>,
        /// File with the endorsement hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        endorsement_auth_file: Option<String>,
        /// File with the owner hierarchy password, needed for --persist ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum IdevidCmd {
    /// List IDevID / IAK objects and certificates provisioned in NV
    List,
    /// Show one IDevID public key and certificate
    Show(HandleArg),
}

#[derive(Subcommand, Debug)]
pub enum CertCmd {
    /// List certificates found in the TCG NV certificate ranges
    List,
    /// Print one certificate (PEM by default)
    Show {
        /// NV index, e.g. 0x01C00002
        index: String,
        /// Output format: pem or der
        #[arg(long, default_value = "pem")]
        format: String,
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum LockoutCmd {
    /// Show failed-attempt counter, limits and whether the TPM is locked
    Show,
    /// Reset the failed-attempt counter (needs the lockout password)
    Reset {
        /// File with the lockout hierarchy password ('-' for stdin; empty if none was set)
        #[arg(long, value_name = "FILE")]
        lockout_auth_file: Option<String>,
    },
    /// Change the lockout limits (unchanged values keep their current setting)
    Set {
        /// Failed attempts allowed before the TPM locks
        #[arg(long, value_name = "N")]
        max_tries: Option<u32>,
        /// Seconds until one failed attempt is forgiven
        #[arg(long, value_name = "SECONDS")]
        interval: Option<u32>,
        /// Seconds the TPM stays locked (0 = until power cycle, 4294967295 = until TPM Clear)
        #[arg(long, value_name = "SECONDS")]
        recovery: Option<u32>,
        /// Skip the confirmation prompt (required in non-interactive use)
        #[arg(short, long)]
        force: bool,
        /// File with the lockout hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        lockout_auth_file: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum LicenseCmd {
    /// Check a license JSON: signature, schema, validity and binding to this TPM
    Validate(LicenseValidateArgs),
    /// Print this device's EK and IDevID fingerprints (what a license binds to)
    Fingerprint,
    /// Print a license skeleton with every field, filled with this device's fingerprints
    Template(LicenseTemplateArgs),
    /// Enroll: validate the license, create the state key and NV counter, write the first state
    Enroll(LicenseEnrollArgs),
    /// Show the current license state (runs crash recovery and rollback checks; read-only)
    Status(LicenseStatusArgs),
    /// Record consumed runtime: write the next state and commit it with one NV increment
    Checkpoint(LicenseCheckpointArgs),
    /// Decide: may the licensed software run? Exit 0 allow, 8 expired, 9 restricted, 4 deny, 5 not enrolled
    Check(LicenseEnforceArgs),
    /// Print the exact bytes the issuer must sign (RFC 8785 JSON without "signature")
    Canonicalize {
        /// License file ('-' for stdin)
        file: String,
        /// Output file ('-' for stdout)
        #[arg(short, long, value_name = "FILE", default_value = "-")]
        output: String,
    },
}

/// License checks shared by `validate` and `enroll`.
#[derive(Args, Debug)]
pub struct LicenseCheckArgs {
    /// License file ('-' for stdin)
    pub file: String,
    /// Trusted issuer key as KEY_ID=FILE (PEM/DER public key or certificate, ECC P-256); repeatable
    #[arg(long, value_name = "KEY_ID=FILE", required = true)]
    pub issuer_key: Vec<String>,
    /// Require this product name
    #[arg(long)]
    pub product: Option<String>,
    /// Evaluate validity at this RFC 3339 UTC time (e.g. from a trusted time source) instead of the OS clock
    #[arg(long, value_name = "TIME")]
    pub time: Option<String>,
    /// Do not check issued_at / valid_until
    #[arg(long)]
    pub no_time_check: bool,
    /// Fail if the license does not bind an IDevID certificate
    #[arg(long)]
    pub require_idevid: bool,
}

#[derive(Args, Debug)]
pub struct LicenseValidateArgs {
    #[command(flatten)]
    pub check: LicenseCheckArgs,
    /// Do not compare the EK / IDevID binding with this TPM (signature and schema only)
    #[arg(long)]
    pub no_device_check: bool,
}

/// Where the license state lives. Defaults suit one license per device.
#[derive(Args, Debug)]
pub struct LicenseStateArgs {
    /// Directory for license-state-a.json / -b.json [default: /var/lib/r2tpm, Windows: %ProgramData%\r2tpm]
    #[arg(long, value_name = "DIR")]
    pub state_dir: Option<String>,
    /// NV counter index that anchors state freshness (owner range 0x01000000-0x01bfffff)
    #[arg(long, value_name = "INDEX", default_value = "0x01800001")]
    pub nv_index: String,
    /// Persistent handle of the TPM HMAC key that authenticates the state
    #[arg(long, value_name = "HANDLE", default_value = "0x81000180")]
    pub state_key: String,
    /// File with the password of the state key, if it has one ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub state_key_auth_file: Option<String>,
}

/// Time-accounting policy for checkpoints.
#[derive(Args, Debug)]
pub struct LicensePolicyArgs {
    /// On a TPM reset/restart: 'continue' counts time while the TPM clock is continuous (orderly reboot),
    /// 'rebase' counts nothing for that interval, 'strict' refuses (restricted mode)
    #[arg(long, value_name = "POLICY", default_value = "continue", value_parser = ["continue", "rebase", "strict"])]
    pub epoch_policy: String,
    /// Proceed even if clockSafe is false (time is counted only as far as the clock advanced)
    #[arg(long)]
    pub allow_unsafe_clock: bool,
}

#[derive(Args, Debug)]
pub struct LicenseEnrollArgs {
    #[command(flatten)]
    pub check: LicenseCheckArgs,
    #[command(flatten)]
    pub state: LicenseStateArgs,
    /// File with the owner hierarchy password (to create the state key and NV counter)
    #[arg(long, value_name = "FILE")]
    pub owner_auth_file: Option<String>,
    /// Password to protect a newly created state key ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub new_state_key_auth_file: Option<String>,
    /// Start over on an enrolled device: remove the NV counter and both state slots first
    #[arg(long)]
    pub reenroll: bool,
    /// Skip the confirmation prompt of --reenroll
    #[arg(short, long)]
    pub force: bool,
    /// Enroll even if clockSafe is false
    #[arg(long)]
    pub allow_unsafe_clock: bool,
}

#[derive(Args, Debug)]
pub struct LicenseEnforceArgs {
    #[command(flatten)]
    pub check: LicenseCheckArgs,
    #[command(flatten)]
    pub state: LicenseStateArgs,
    #[command(flatten)]
    pub policy: LicensePolicyArgs,
    /// Allowed difference in seconds between OS-clock and TPM-clock progress (NTP, scheduling)
    #[arg(long, value_name = "SECONDS", default_value_t = 120)]
    pub clock_tolerance: u64,
    /// When the OS clock looks set back: 'warn' (default) or 'restrict' (restricted mode)
    #[arg(long, value_name = "POLICY", default_value = "warn", value_parser = ["warn", "restrict"])]
    pub os_clock_policy: String,
    /// Also record a checkpoint when the decision is ALLOW or EXPIRED
    #[arg(long)]
    pub checkpoint: bool,
}

#[derive(Args, Debug)]
pub struct LicenseStatusArgs {
    #[command(flatten)]
    pub state: LicenseStateArgs,
    /// Do not check that the state's EK fingerprint belongs to this TPM
    #[arg(long)]
    pub no_device_check: bool,
}

#[derive(Args, Debug)]
pub struct LicenseCheckpointArgs {
    #[command(flatten)]
    pub state: LicenseStateArgs,
    #[command(flatten)]
    pub policy: LicensePolicyArgs,
    /// Do not check that the state's EK fingerprint belongs to this TPM
    #[arg(long)]
    pub no_device_check: bool,
}

#[derive(Args, Debug)]
pub struct LicenseTemplateArgs {
    /// Product name to put in the license
    #[arg(long, default_value = "industrial-edge-runtime")]
    pub product: String,
    /// License id (default: LIC-<year>-000001)
    #[arg(long)]
    pub license_id: Option<String>,
    /// Issuer key id to put in signature.key_id
    #[arg(long, default_value = "license-issuer-2026")]
    pub key_id: String,
    /// Days from now until valid_until
    #[arg(long, default_value_t = 365)]
    pub valid_days: u32,
    /// entitlements.runtime_limit_seconds
    #[arg(long, default_value_t = 31_536_000)]
    pub runtime_limit_seconds: u64,
    /// Which EK the license binds to: rsa2048 or ecc-p256
    #[arg(long, default_value = "rsa2048")]
    pub ek_alg: String,
    /// Do not read this TPM; leave placeholder fingerprints
    #[arg(long)]
    pub no_device: bool,
    /// Output file ('-' for stdout)
    #[arg(short, long, value_name = "FILE", default_value = "-")]
    pub output: String,
}

#[derive(Subcommand, Debug)]
pub enum JwtCmd {
    /// Sign a JSON payload as a JWT with a TPM key
    Sign(JwtSignArgs),
    /// Verify a JWT against a certificate and print its payload
    Verify(JwtVerifyArgs),
}

#[derive(Args, Debug)]
pub struct JwtSignArgs {
    /// Persistent handle of the signing key (rsa2048 or ecc-p256)
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    /// Certificate (PEM or DER) of that key; its SHA-256 fingerprint becomes the kid
    #[arg(long, value_name = "FILE")]
    pub cert: String,
    /// JSON object payload ('-' for stdin)
    #[arg(short, long, value_name = "FILE", default_value = "-")]
    pub payload: String,
    /// Add an exp claim this many seconds from now
    #[arg(long, value_name = "SECONDS")]
    pub expires_in: Option<u64>,
    /// File with the key password ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub auth_file: Option<String>,
    /// Output file ('-' for stdout)
    #[arg(short, long, value_name = "FILE", default_value = "-")]
    pub output: String,
}

#[derive(Args, Debug)]
pub struct JwtVerifyArgs {
    /// Certificate (PEM or DER) holding the public key
    #[arg(long, value_name = "FILE")]
    pub cert: String,
    /// Token file ('-' for stdin)
    #[arg(short, long, value_name = "FILE", default_value = "-")]
    pub input: String,
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Persistent handle of the signing key (rsa2048 or ecc-p256)
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    /// Certificate (PEM or DER) of that key
    #[arg(long, value_name = "FILE")]
    pub cert: String,
    /// File with the bearer token clients must send (at least 16 characters)
    #[arg(long, value_name = "FILE")]
    pub token_file: String,
    /// Address to listen on (no TLS: keep it on loopback or put a TLS proxy in front)
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1:8443")]
    pub listen: String,
    /// Lifetime in seconds of issued tokens
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    pub expires_in: u64,
    /// Largest accepted request body in bytes
    #[arg(long, value_name = "BYTES", default_value_t = 65536)]
    pub max_body: usize,
    /// File with the key password ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub auth_file: Option<String>,
    /// Do not serve the web page at / (API endpoints only)
    #[arg(long)]
    pub no_ui: bool,
}

#[derive(Subcommand, Debug)]
pub enum CounterCmd {
    /// Define a new 8-byte monotonic counter
    Define {
        index: String,
        /// Show what would be defined without changing the TPM
        #[arg(short = 'n', long)]
        dry_run: bool,
        /// File with the owner hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
        /// File with the password to protect the new counter ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        index_auth_file: Option<String>,
    },
    /// Add one to a counter and print the new value (the first call starts it)
    Increment {
        index: String,
        /// File with the password of the counter or its owner ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        auth_file: Option<String>,
    },
    /// Print the current value of a counter
    Read {
        index: String,
        /// File with the password of the counter or its owner ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        auth_file: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum NvCmd {
    /// List defined NV indexes
    List,
    /// Read an NV index
    Read {
        index: String,
        #[arg(short, long, value_name = "FILE")]
        output: Option<String>,
        /// File with the password of the index or its authorising hierarchy ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        auth_file: Option<String>,
    },
    /// Write data to an NV index
    Write {
        index: String,
        /// Input file ('-' for stdin)
        #[arg(short, long, value_name = "FILE")]
        input: String,
        /// File with the password of the index or its authorising hierarchy ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        auth_file: Option<String>,
    },
    /// Define a new NV index (owner-readable/writable, plus its own password)
    Define {
        index: String,
        /// Size in bytes
        #[arg(long)]
        size: u16,
        /// Show what would be defined without changing the TPM
        #[arg(short = 'n', long)]
        dry_run: bool,
        /// File with the owner hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
        /// File with the password to protect the new index ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        index_auth_file: Option<String>,
    },
    /// Monotonic counters: define, increment, read (the value can never go down)
    #[command(subcommand)]
    Counter(CounterCmd),
    /// Remove an NV index and its data
    Undefine {
        index: String,
        /// Skip the confirmation prompt (required in non-interactive use)
        #[arg(short, long)]
        force: bool,
        /// File with the owner hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum KeyCmd {
    /// List persistent (and optionally transient) handles
    List {
        #[arg(short, long)]
        all: bool,
    },
    /// Show a key's public part (PEM)
    Show(HandleArg),
    /// Create a key under the owner hierarchy
    Create {
        /// rsa2048, ecc-p256, aes128, aes256
        #[arg(long, default_value = "rsa2048")]
        alg: String,
        /// Persistent handle to store the key at (0x81000000-0x817fffff)
        #[arg(long, value_name = "HANDLE")]
        persist: String,
        /// File with the owner hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
        /// File with the password to protect the new key ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        key_auth_file: Option<String>,
    },
    /// Release a transient handle
    Flush(HandleArg),
    /// Evict a persistent handle
    Delete {
        handle: String,
        /// Skip the confirmation prompt (required in non-interactive use)
        #[arg(short, long)]
        force: bool,
        /// File with the owner hierarchy password ('-' for stdin)
        #[arg(long, value_name = "FILE")]
        owner_auth_file: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct HandleArg {
    /// TPM handle, e.g. 0x81010001
    pub handle: Option<String>,
}

#[derive(Args, Debug)]
pub struct CryptArgs {
    /// Key handle, e.g. 0x81000001
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    /// Input file ('-' for stdin)
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub input: String,
    /// Output file ('-' for stdout)
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub output: String,
    /// File with the key's password, if it has one ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub auth_file: Option<String>,
}

#[derive(Args, Debug)]
pub struct SignArgs {
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub input: String,
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub output: String,
    #[arg(long, default_value = "sha256")]
    pub hash: String,
    /// File with the key's password, if it has one ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub auth_file: Option<String>,
    /// Signature format: tpm (TPMT_SIGNATURE) or der (RSA raw / ECDSA DER)
    #[arg(long, default_value = "tpm")]
    pub format: String,
}

#[derive(Args, Debug)]
pub struct VerifyArgs {
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub input: String,
    #[arg(long, value_name = "FILE")]
    pub signature: String,
    #[arg(long, default_value = "sha256")]
    pub hash: String,
    /// Signature format: tpm (TPMT_SIGNATURE) or der (RSA raw / ECDSA DER)
    #[arg(long, default_value = "tpm")]
    pub format: String,
}

#[derive(Args, Debug)]
pub struct HashArgs {
    #[arg(short, long, default_value = "-", value_name = "FILE")]
    pub input: String,
    #[arg(long, default_value = "sha256")]
    pub alg: String,
}

#[derive(Args, Debug)]
pub struct QuoteArgs {
    #[arg(long, value_name = "HANDLE")]
    pub key: String,
    #[arg(long, value_delimiter = ',')]
    pub pcr: Vec<u8>,
    /// Anti-replay nonce, hex (up to 64 bytes)
    #[arg(long, value_name = "HEX")]
    pub nonce: Option<String>,
    /// PCR bank to quote
    #[arg(long, default_value = "sha256")]
    pub bank: String,
    /// Hash used for the signature
    #[arg(long, default_value = "sha256")]
    pub hash: String,
    /// File with the key's password, if it has one ('-' for stdin)
    #[arg(long, value_name = "FILE")]
    pub auth_file: Option<String>,
    /// Write the raw attestation data (what the signature covers) to FILE
    #[arg(long, value_name = "FILE")]
    pub attest_out: Option<String>,
    /// Write the TPMT_SIGNATURE to FILE (check with `verify --signature`)
    #[arg(long, value_name = "FILE")]
    pub signature_out: Option<String>,
}
