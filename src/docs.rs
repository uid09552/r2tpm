//! Built-in documentation: one source for the terminal (`r2tpm docs`) and the
//! man pages (`r2tpm docs --man-dir DIR`). Table columns documented here must
//! match what the commands print; `docs::tests` checks every command has a topic.

use std::fmt::Write;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Command,
    Concept,
}

pub enum Block {
    Para(&'static str),
    /// Shell session: `$ ` lines are commands, other lines are output.
    Example(&'static str),
    Bullets(&'static [&'static str]),
    /// First column is the term; the other columns describe it.
    Table(&'static [&'static str], &'static [&'static [&'static str]]),
}

pub struct Section {
    pub title: &'static str,
    pub blocks: &'static [Block],
}

pub struct Topic {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub kind: Kind,
    pub summary: &'static str,
    pub sections: &'static [Section],
    pub see_also: &'static [&'static str],
}

use Block::*;

macro_rules! sec {
    ($t:expr, [$($b:expr),* $(,)?]) => { Section { title: $t, blocks: &[$($b),*] } };
}

pub static TOPICS: &[Topic] = &[
    // ------------------------------------------------------------ concepts
    Topic {
        name: "tpm",
        aliases: &[],
        kind: Kind::Concept,
        summary: "What a TPM 2.0 is and what r2tpm does with it",
        sections: &[
            sec!(
                "PURPOSE",
                [
                    Para(
                        "A TPM (Trusted Platform Module) is a small secure chip, or firmware/virtual equivalent, that keeps secrets and proves facts about the machine. Private keys created inside it never leave it: you ask the TPM to sign or decrypt, and it returns only the result."
                    ),
                    Para(
                        "r2tpm is a command-line tool to look inside a TPM 2.0 and use it: list its keys, certificates and storage, create keys, sign, encrypt, and produce attestation quotes."
                    ),
                ]
            ),
            sec!(
                "WHAT THE TPM HOLDS",
                [Table(
                    &["thing", "what it is", "see"],
                    &[
                        &[
                            "handles",
                            "Numbers that name objects inside the TPM: loaded keys, stored keys, NV storage.",
                            "r2tpm docs handles"
                        ],
                        &[
                            "keys",
                            "Asymmetric (RSA, ECC) and symmetric (AES) keys created by the TPM.",
                            "r2tpm docs key"
                        ],
                        &[
                            "EK",
                            "Endorsement Key: the chip's permanent identity key, certified by the manufacturer.",
                            "r2tpm docs ek"
                        ],
                        &[
                            "NV",
                            "Non-volatile storage: small named blobs, often certificates.",
                            "r2tpm docs nv"
                        ],
                        &[
                            "PCRs",
                            "Registers recording what software booted; they can only be extended, never set.",
                            "r2tpm docs pcr"
                        ],
                        &[
                            "hierarchies",
                            "Owner, endorsement and platform: three independent trees of keys with their own passwords.",
                            "r2tpm docs hierarchies"
                        ],
                    ]
                ),]
            ),
            sec!(
                "HOW r2tpm REACHES THE TPM",
                [Table(
                    &["platform", "path"],
                    &[
                        &[
                            "Linux",
                            "/dev/tpmrm0 (kernel resource manager), else /dev/tpm0. Override with --device PATH."
                        ],
                        &[
                            "Windows",
                            "TPM Base Services (tbs.dll). Run from an elevated prompt."
                        ],
                        &[
                            "simulator",
                            "--device tcp:HOST:PORT for a software TPM such as swtpm (testing only)."
                        ],
                    ]
                ),]
            ),
            sec!(
                "FIRST COMMANDS TO TRY",
                [Example(
                    "$ r2tpm info          # who made it, what it supports\n$ r2tpm slots         # how full is it\n$ r2tpm ek list       # its identity keys and certificates\n$ r2tpm docs          # this documentation index"
                ),]
            ),
        ],
        see_also: &["handles", "hierarchies", "output"],
    },
    Topic {
        name: "handles",
        aliases: &["transient", "persistent", "range_start", "ranges"],
        kind: Kind::Concept,
        summary: "Handles: transient, persistent, NV and other TPM object numbers",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Everything inside a TPM is named by a 32-bit number called a handle, written in hex with a 0x prefix. The top byte says what kind of thing it is, so the first handle of each kind is a fixed 'range start'. Commands such as slots, key list and nv list show these numbers."
                ),]
            ),
            sec!(
                "HANDLE TYPES",
                [Table(
                    &["type", "range_start", "meaning"],
                    &[
                        &[
                            "transient",
                            "0x80000000",
                            "Objects loaded into the TPM's working memory. Gone when the program exits (the kernel frees them) or the TPM restarts. Only a few fit at once (often 3)."
                        ],
                        &[
                            "persistent",
                            "0x81000000",
                            "Keys stored permanently in the TPM. They survive reboot and are the ones you reference with --key. Owner range 0x81000000-0x817fffff; the EK conventionally lives at 0x81010001."
                        ],
                        &[
                            "nv",
                            "0x01000000",
                            "NV indexes: named storage blobs. Owner-definable range 0x01000000-0x01bfffff; manufacturer certificates sit around 0x01c00000-0x01c0ffff."
                        ],
                        &[
                            "pcr",
                            "0x00000000",
                            "Platform Configuration Registers 0-23 (see: r2tpm docs pcr)."
                        ],
                        &[
                            "permanent",
                            "0x40000000",
                            "Fixed names for the hierarchies: owner 0x40000001, null 0x40000007, lockout 0x4000000a, endorsement 0x4000000b, platform 0x4000000c."
                        ],
                    ]
                ),]
            ),
            sec!(
                "TRANSIENT vs PERSISTENT",
                [Para(
                    "A transient key is created or loaded for one use and disappears. A persistent key was copied into permanent TPM storage with key create --persist HANDLE and stays until you delete it. Persistent storage is scarce, so slots shows how many are left."
                ),]
            ),
            sec!(
                "WRITING HANDLES",
                [Bullets(&[
                    "Always use hex with a 0x prefix: 0x81010001. Plain decimal is rejected.",
                    "key create and ek create --persist only accept the owner persistent range 0x81000000-0x817fffff.",
                    "nv define only accepts 0x01000000-0x01bfffff.",
                ]),]
            ),
        ],
        see_also: &["slots", "key", "nv", "hierarchies"],
    },
    Topic {
        name: "hierarchies",
        aliases: &["auth", "passwords"],
        kind: Kind::Concept,
        summary: "Owner, endorsement and platform hierarchies, and passwords",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "A TPM has independent hierarchies, each with its own root and its own password (called an auth value). Which one you use decides who controls the objects created under it."
                ),]
            ),
            sec!(
                "HIERARCHIES",
                [Table(
                    &["hierarchy", "handle", "used for", "r2tpm flag"],
                    &[
                        &[
                            "owner",
                            "0x40000001",
                            "Your own keys and NV storage. Normally controlled by the machine owner.",
                            "--owner-auth-file"
                        ],
                        &[
                            "endorsement",
                            "0x4000000b",
                            "The EK, the chip's identity. Owned by the privacy-sensitive side.",
                            "--endorsement-auth-file"
                        ],
                        &[
                            "platform",
                            "0x4000000c",
                            "Firmware. Not normally available to the OS after boot.",
                            "(not used)"
                        ],
                        &[
                            "lockout",
                            "0x4000000a",
                            "Resets the dictionary-attack lockout counter.",
                            "(not used)"
                        ],
                    ]
                ),]
            ),
            sec!(
                "PASSWORDS",
                [
                    Para(
                        "A new TPM usually has empty passwords, so you need no flag. When a password is set, give it in a file, never on the command line (it would show up in process listings and shell history)."
                    ),
                    Example(
                        "$ printf 'mypassword' > owner.pw && chmod 600 owner.pw\n$ r2tpm key create --persist 0x81000001 --owner-auth-file owner.pw\n$ r2tpm sign --key 0x81000001 -i msg --auth-file key.pw"
                    ),
                    Bullets(&[
                        "--auth-file - reads the password from standard input.",
                        "On Linux, --auth-file /dev/fd/3 reads a file descriptor.",
                        "One trailing newline is removed. Maximum 64 bytes.",
                        "Passwords travel to the TPM as a plain password session; use only with a local TPM or a simulator.",
                        "A wrong or missing password gives TPM_RC_AUTH_FAIL and exit code 4. Repeated failures can lock the TPM (dictionary-attack protection).",
                    ]),
                ]
            ),
        ],
        see_also: &["key", "nv", "ek"],
    },
    Topic {
        name: "output",
        aliases: &["tables", "json", "plain", "formats"],
        kind: Kind::Concept,
        summary: "Output formats and how to read the printed tables",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "List commands print tables; show commands print key/value fields. The same data is available in three forms so you can read it, grep it, or parse it."
                ),]
            ),
            sec!(
                "FORMATS",
                [Table(
                    &["flag", "form", "stable?"],
                    &[
                        &[
                            "(default)",
                            "Aligned columns with a header. Empty results print '(none)' on stderr.",
                            "No - may change between releases"
                        ],
                        &[
                            "--plain",
                            "One record per line, tab-separated, no header. Show commands print key<TAB>value, or only PEM text.",
                            "Yes"
                        ],
                        &[
                            "--json",
                            "List commands: {\"items\":[{column: value}]}. Show commands: one object. Hex values are lowercase strings.",
                            "Yes (additive changes only)"
                        ],
                    ]
                ),]
            ),
            sec!(
                "STREAMS",
                [Bullets(&[
                    "Data goes to stdout. Messages, warnings, progress and errors go to stderr, so pipes stay clean.",
                    "-q/--quiet silences non-essential stderr messages. -d/--debug adds command and response codes (never secrets).",
                    "Binary output (signatures, ciphertext, NV data) is raw bytes: use -o FILE or redirect it. In a terminal, nv read prints hex instead.",
                ]),]
            ),
            sec!(
                "TABLES YOU WILL SEE",
                [
                    Table(
                        &["command", "columns"],
                        &[
                            &["slots", "type, used, available, range_start"],
                            &["key list", "handle, kind, alg, name"],
                            &["nv list", "index, type, size, written, attributes"],
                            &["pcr list/read", "bank, index, value"],
                            &["ek list, idevid list", "handle, alg, name, certificate"],
                            &["cert list", "index, subject, issuer, not_after, key"],
                        ]
                    ),
                    Para(
                        "Each column is explained on the page of its command, e.g. r2tpm docs slots."
                    ),
                ]
            ),
            sec!(
                "EXAMPLES",
                [Example(
                    "$ r2tpm key list --plain | cut -f1\n$ r2tpm key list --json | jq -r '.items[].handle'\n$ r2tpm info --json | jq .pcr_banks"
                ),]
            ),
        ],
        see_also: &["exit-codes", "tpm"],
    },
    Topic {
        name: "exit-codes",
        aliases: &["exit", "errors"],
        kind: Kind::Concept,
        summary: "Exit status values for scripts",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Scripts should test the exit status, not parse messages. These codes are stable."
                ),]
            ),
            sec!(
                "EXIT STATUS",
                [Table(
                    &["code", "meaning", "typical cause"],
                    &[
                        &["0", "Success", ""],
                        &["1", "General or I/O error", "unreadable or unwritable file"],
                        &[
                            "2",
                            "Usage error",
                            "bad flag, malformed handle, unknown algorithm, value out of range"
                        ],
                        &[
                            "3",
                            "TPM device missing or inaccessible",
                            "no /dev/tpm*, not in the tss group, TBS unavailable"
                        ],
                        &[
                            "4",
                            "TPM returned an error or a bad response",
                            "wrong password, invalid signature, key cannot do that operation"
                        ],
                        &[
                            "5",
                            "Object not found",
                            "handle, NV index, certificate or PCR bank does not exist"
                        ],
                        &["6", "Reserved", "(unused)"],
                        &[
                            "7",
                            "Confirmation refused",
                            "destructive command without a terminal and without --force"
                        ],
                        &[
                            "8",
                            "License expired",
                            "license check: runtime or calendar period used up"
                        ],
                        &[
                            "9",
                            "License restricted",
                            "license check: unsafe clock, TPM epoch change, or incomplete state recovery"
                        ],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Bullets(&[
                    "verify exits 0 and prints 'valid', or exits 4 and prints 'invalid'.",
                    "Errors name the TPM response, e.g. TPM_RC_AUTH_FAIL (0x0000098e), and say what to do next.",
                ]),]
            ),
        ],
        see_also: &["output", "hierarchies"],
    },
    // ------------------------------------------------------------ commands
    Topic {
        name: "info",
        aliases: &[],
        kind: Kind::Command,
        summary: "Show manufacturer, firmware and capabilities",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Identify the TPM and see what it supports before you rely on it: who made it, which specification revision, which hash banks and algorithms, and whether passwords or lockout are set."
                ),]
            ),
            sec!("USAGE", [Example("$ r2tpm info\n$ r2tpm info --json")]),
            sec!(
                "FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &[
                            "family, spec_revision, spec_year",
                            "TPM specification the chip implements, e.g. 2.0 revision 1.59."
                        ],
                        &[
                            "manufacturer, vendor",
                            "Four-letter manufacturer code (INTC, IFX, STM, MSFT, IBM...) and the vendor string."
                        ],
                        &[
                            "firmware, firmware_raw",
                            "Firmware version (major.minor) and the two raw words."
                        ],
                        &[
                            "pcr_banks",
                            "Hash algorithms with allocated PCRs, e.g. sha1, sha256."
                        ],
                        &["algorithms", "Algorithms the TPM supports."],
                        &["nv_buffer_max", "Largest single NV read/write in bytes."],
                        &[
                            "owner_auth_set, endorsement_auth_set, lockout_auth_set",
                            "true when that hierarchy already has a password."
                        ],
                        &[
                            "in_lockout, lockout_counter, lockout_max_tries",
                            "Dictionary-attack protection: failed-password count and its limit."
                        ],
                        &[
                            "lockout_interval_s, lockout_recovery_s",
                            "Seconds before the failure counter drops, and before lockout recovers."
                        ],
                    ]
                ),]
            ),
        ],
        see_also: &["slots", "tpm"],
    },
    Topic {
        name: "slots",
        aliases: &[],
        kind: Kind::Command,
        summary: "Show used and free handle slots (transient, persistent, NV)",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "A TPM has very little memory. slots tells you how much room is left for loaded keys, stored keys and NV indexes, before a command fails because the TPM is full."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm slots\ntype        used  available  range_start\ntransient   0     3          0x80000000\npersistent  3     62         0x81000000\nnv          0     -          0x01000000"
                )]
            ),
            sec!(
                "COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &[
                            "type",
                            "Kind of storage: transient, persistent or nv (see: r2tpm docs handles)."
                        ],
                        &[
                            "used",
                            "How many are in use now. transient: objects currently loaded. persistent: keys stored permanently. nv: NV indexes defined."
                        ],
                        &[
                            "available",
                            "How many more fit. transient: more objects that can be loaded at once. persistent: free permanent key slots. nv: '-', because NV space is measured in bytes, not slots."
                        ],
                        &[
                            "range_start",
                            "First handle of that kind; every handle of the kind starts with the same top byte."
                        ],
                    ]
                ),]
            ),
            sec!(
                "NEXT STEPS",
                [Bullets(&[
                    "See what occupies the slots: r2tpm key list --all, r2tpm nv list.",
                    "Free a persistent slot: r2tpm key delete HANDLE. Free an NV index: r2tpm nv undefine INDEX.",
                    "If transient 'available' is 0, a previous program leaked objects; key flush HANDLE releases one.",
                ]),]
            ),
        ],
        see_also: &["handles", "key", "nv"],
    },
    Topic {
        name: "clock",
        aliases: &["time", "counters"],
        kind: Kind::Command,
        summary: "Show TPM time, reset/restart counters and the lockout counter",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "The TPM has its own clock that software cannot set. Together with its counters it lets you tell whether the machine was rebooted, suspended or tampered with, and detect rollback or time-drift attacks: if the numbers move in a way the operating system cannot explain, do not trust the OS clock."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm clock
$ r2tpm clock --json"
                )]
            ),
            sec!(
                "FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &[
                            "time_ms / time",
                            "Milliseconds since the TPM was last powered on. Starts again at 0 after every power cycle."
                        ],
                        &[
                            "clock_ms / clock",
                            "Milliseconds the TPM has been running in total. Keeps counting across reboots; does not return to 0. Use it as the long-term tick source."
                        ],
                        &[
                            "reset_count",
                            "Number of TPM resets (power-off/on cycles) since the last TPM Clear."
                        ],
                        &[
                            "restart_count",
                            "Number of restarts without a full power loss (e.g. resume from hibernate) since the last reset."
                        ],
                        &[
                            "clock_safe",
                            "true if clock_ms has never been set forward or run irregularly. false means it may have been adjusted: do not rely on it."
                        ],
                        &[
                            "lockout_counter",
                            "Failed authorisation attempts counted towards the dictionary-attack lockout."
                        ],
                        &["max_auth_fail", "Failures allowed before the TPM locks."],
                        &[
                            "lockout_interval_s",
                            "Seconds for one failure to be forgiven."
                        ],
                        &["lockout_recovery_s", "Seconds to wait after a lockout."],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Para(
                    "Typical check: store clock_ms, reset_count and restart_count; later, if reset_count is unchanged then clock_ms minus the old value must match the real elapsed time; if reset_count grew, a reboot happened. Values are not signed here; for proof to a third party use quote, which includes the same clock fields."
                )]
            ),
        ],
        see_also: &["quote", "info", "output"],
    },
    Topic {
        name: "lockout",
        aliases: &["da", "dictionary-attack"],
        kind: Kind::Command,
        summary: "Show, reset and tune the dictionary-attack lockout",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "A TPM protects passwords against guessing. Every wrong password adds one to a failed-attempt counter; when it reaches the limit the TPM locks and refuses password-protected operations for a while. lockout shows that state and, with the lockout password, clears the counter or changes the limits."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm lockout show\n$ r2tpm lockout reset --lockout-auth-file lockout.pw\n$ r2tpm lockout set --max-tries 10 --interval 600 --recovery 86400 --force"
                )]
            ),
            sec!(
                "lockout show FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &[
                            "in_lockout",
                            "true while the TPM is locked and refuses password checks."
                        ],
                        &[
                            "lockout_auth_set",
                            "true if a lockout password was set. false means anyone can reset or change the limits."
                        ],
                        &["failed_attempts", "Current failed-attempt count."],
                        &["max_tries", "Failures allowed before the TPM locks."],
                        &[
                            "interval_s",
                            "Seconds for one failed attempt to be forgiven."
                        ],
                        &[
                            "recovery_s",
                            "Seconds the TPM stays locked after reaching the limit. 0 = until the next power cycle, 4294967295 = until TPM Clear."
                        ],
                    ]
                ),]
            ),
            sec!(
                "RESET AND SET",
                [Bullets(&[
                    "reset sets failed_attempts back to 0. It needs the lockout password (--lockout-auth-file; omit it if none is set). Wrong lockout passwords count too and are subject to their own lockout.",
                    "set changes the limits; options you leave out keep their current value. Weakening them (huge max-tries, tiny recovery) makes password guessing easier, so it asks for confirmation or --force. --max-tries 0 is refused.",
                    "Neither command touches keys or data.",
                ]),]
            ),
        ],
        see_also: &["clock", "hierarchies", "info"],
    },
    Topic {
        name: "jwt",
        aliases: &["token"],
        kind: Kind::Command,
        summary: "Issue and verify signed JWTs with a TPM key",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Turn a JSON payload into a JSON Web Token (JWT) signed by a key that never leaves the TPM. Anyone holding the matching certificate can verify the token, so it proves 'this statement came from the machine that owns this TPM key'. Typical use: a device attests facts about itself to a server."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ echo '{\"sub\":\"device-1\"}' | r2tpm jwt sign --key 0x81000001 \\\n      --cert device.crt --expires-in 300 > token.jwt\n$ r2tpm jwt verify --cert device.crt -i token.jwt\nvalid:    true\nalg:      ES256\nkid:      06f0c60d...\npayload:  {\"iat\":1798104776,\"exp\":1798105076,\"sub\":\"device-1\"}"
                )]
            ),
            sec!(
                "HOW IT WORKS",
                [Bullets(&[
                    "Algorithm follows the key: rsa2048 gives RS256, ecc-p256 gives ES256. Other key types are refused.",
                    "The header carries kid = the lowercase hex SHA-256 fingerprint of the certificate (the same value as openssl x509 -fingerprint -sha256 without colons) and x5t#S256, the same hash in base64url.",
                    "sign checks that the certificate really holds the public key of --key, so a token can never carry a kid that points at the wrong certificate.",
                    "The payload must be a JSON object. r2tpm adds iat (now) unless present, and exp when --expires-in is given. Everything else is kept as you wrote it.",
                ]),]
            ),
            sec!(
                "VERIFY CHECKS",
                [Bullets(&[
                    "Token has exactly three base64url parts; the algorithm must equal the one implied by the certificate key ('none' and mismatches are rejected).",
                    "kid must equal the certificate's fingerprint.",
                    "The signature is checked by the TPM (the public key is loaded for verification only). Invalid gives exit 4.",
                    "exp and nbf are compared with the system clock; an expired token gives exit 4.",
                    "Trust in the certificate itself is yours to decide: r2tpm does not check its chain. Pin the certificate you expect.",
                ]),]
            ),
            sec!(
                "OPTIONS",
                [Table(
                    &["flag", "meaning"],
                    &[
                        &[
                            "--key HANDLE",
                            "sign: persistent key, e.g. 0x81000001 (see: r2tpm key list)."
                        ],
                        &[
                            "--cert FILE",
                            "Certificate in PEM or DER. For sign it must belong to the key."
                        ],
                        &[
                            "-p, --payload FILE",
                            "sign: JSON object ('-' for stdin, default)."
                        ],
                        &["--expires-in SECONDS", "sign: add an exp claim."],
                        &[
                            "--auth-file FILE",
                            "sign: password of the key, if it has one."
                        ],
                        &[
                            "-i, --input FILE",
                            "verify: the token ('-' for stdin, default)."
                        ],
                        &[
                            "-o, --output FILE",
                            "sign: where to write the token ('-' for stdout, default)."
                        ],
                    ]
                ),]
            ),
        ],
        see_also: &["serve", "sign", "key", "clock"],
    },
    Topic {
        name: "serve",
        aliases: &["server", "http"],
        kind: Kind::Command,
        summary: "Run a small HTTP attestation service",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Offers jwt sign and verify over HTTP so other programs can ask this machine's TPM to attest. It is one process, one request at a time, standard library only."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm serve --key 0x81000001 --cert device.crt --token-file api.token\n$ curl -H \"Authorization: Bearer $(cat api.token)\" \\\n      --data '{\"sub\":\"web\"}' http://127.0.0.1:8443/attest"
                )]
            ),
            sec!(
                "ENDPOINTS",
                [Table(
                    &["request", "meaning"],
                    &[
                        &["GET /healthz", "Returns ok. No token needed."],
                        &[
                            "GET /certificate",
                            "The certificate in PEM. No token needed."
                        ],
                        &[
                            "POST /attest",
                            "Body: a JSON object. Answer: {\"token\": \"...\"}. The token expires after --expires-in seconds (default 300)."
                        ],
                        &[
                            "POST /verify",
                            "Body: a token. Answer: valid, alg, kid and payload; 401 with the reason if invalid."
                        ],
                        &[
                            "GET /clock",
                            "TPM time, clock, reset and restart counters (see: r2tpm docs clock)."
                        ],
                    ]
                ),]
            ),
            sec!(
                "WEB PAGE",
                [Bullets(&[
                    "Open http://127.0.0.1:8443/ in a browser: a dark, terminal-style page rendered by the server (plain HTML and CSS, no JavaScript, no framework). Log in with the same token; the page shows the TPM clock and certificate and has forms to sign a payload and verify a token.",
                    "The browser gets a session cookie (HttpOnly, SameSite=Strict, 30 minutes, kept in memory only). The cookie works for the page only, never for the API endpoints.",
                    "Forms are refused unless Origin or Referer matches the Host header; all shown values are HTML-escaped and a strict Content-Security-Policy is sent. A wrong login waits 0.75 s.",
                    "--no-ui turns the page off and leaves only the API.",
                ]),]
            ),
            sec!(
                "SECURITY",
                [Bullets(&[
                    "Every endpoint except /healthz and /certificate needs 'Authorization: Bearer TOKEN'. The token comes from --token-file (at least 16 characters) and is compared in constant time.",
                    "Listens on 127.0.0.1:8443 by default. There is no TLS: if you listen on another address, put a TLS proxy in front, or the token travels in clear text.",
                    "Only these endpoints exist. Commands that change the TPM (nv, key create/delete, pcr extend, lockout, ...) are deliberately not served.",
                    "Limits: 16 KiB of headers, --max-body bytes of body (default 65536), 10 s timeouts. Requests are handled one at a time, so a busy client delays others.",
                    "The key password (--auth-file) is read once at start and never logged.",
                ]),]
            ),
        ],
        see_also: &["jwt", "clock", "key"],
    },
    Topic {
        name: "license",
        aliases: &["licence", "licensing"],
        kind: Kind::Command,
        summary: "Validate device-bound licenses and keep rollback-proof license state",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "A license is a JSON document signed by the licensing authority. It names the device it was issued for by the fingerprint of the TPM's endorsement key (EK) and, optionally, of the device's IDevID certificate. license validate checks that the license is genuine, unmodified, in its validity window and bound to the TPM in this machine, so a copied or edited license is rejected. Requirements: docs/licensing.md."
                ),]
            ),
            sec!(
                "WORKFLOW",
                [Example(
                    "issuer$  openssl genpkey -algorithm EC \\\n           -pkeyopt ec_paramgen_curve:P-256 -out issuer.key\nissuer$  openssl pkey -in issuer.key -pubout -out issuer.pub\ndevice$  r2tpm license fingerprint            # send to the issuer\ndevice$  r2tpm license template -o lic.json    # or the issuer fills it\nissuer$  r2tpm license canonicalize lic.json -o lic.payload\nissuer$  openssl dgst -sha256 -sign issuer.key lic.payload | base64 -w0\n         (put the result into signature.value)\ndevice$  r2tpm license validate lic.json \\\n           --issuer-key license-issuer-2026=issuer.pub"
                )]
            ),
            sec!(
                "LICENSE FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &["schema_version", "Must be 1."],
                        &[
                            "license_id, product",
                            "Non-empty strings. --product makes validate require a product."
                        ],
                        &[
                            "issued_at, valid_until",
                            "RFC 3339 UTC, e.g. 2027-12-01T00:00:00Z."
                        ],
                        &[
                            "device_binding",
                            "Object with ek_fingerprint and idevid_certificate_fingerprint."
                        ],
                        &[
                            "  ek_fingerprint",
                            "sha256: + hex SHA-256 of the EK public key (SubjectPublicKeyInfo DER). See license fingerprint."
                        ],
                        &[
                            "  idevid_certificate_fingerprint",
                            "sha256: + hex SHA-256 of the IDevID certificate DER, or null to not bind an IDevID."
                        ],
                        &[
                            "entitlements",
                            "Object with runtime_limit_seconds, features and data."
                        ],
                        &[
                            "  runtime_limit_seconds",
                            "Non-negative integer. Enforced by license check (exit 8 when used up)."
                        ],
                        &["  features", "Array of strings."],
                        &[
                            "  data",
                            "Any JSON: your own signed entitlement data. Printed by validate so the application can use it."
                        ],
                        &[
                            "signature",
                            "{algorithm: ES256, key_id, value: base64 ECDSA P-256 signature, raw r||s or DER}."
                        ],
                    ]
                ),]
            ),
            sec!(
                "WHAT IS SIGNED",
                [Para(
                    "The signature covers the whole license except the signature object, in RFC 8785 canonical JSON form (keys sorted, no whitespace). So reformatting or reordering the file does not break it, but any change of a value does. license canonicalize prints exactly these bytes. Only integers are allowed (no fractions, |n| <= 2^53) and duplicate keys are rejected, so every license has one canonical form."
                ),]
            ),
            sec!(
                "validate CHECKS",
                [Table(
                    &["check", "fails when"],
                    &[
                        &[
                            "schema",
                            "a field is missing or malformed, or the JSON is invalid."
                        ],
                        &[
                            "signature",
                            "unknown algorithm or key_id, bad base64, or the signature does not match (checked by the TPM)."
                        ],
                        &["product", "--product differs from the license."],
                        &[
                            "validity",
                            "now is before issued_at or not before valid_until. now is the OS clock unless --time gives a trusted time."
                        ],
                        &[
                            "ek binding",
                            "no EK of this TPM (persistent, certificate, or derived from the TCG templates) has the license fingerprint."
                        ],
                        &[
                            "idevid binding",
                            "the license binds an IDevID and no IDevID certificate here has that fingerprint."
                        ],
                        &[
                            "idevid chain",
                            "always warn: the certificate chain and the EK-to-IDevID binding are not verified yet."
                        ],
                    ]
                ),]
            ),
            sec!(
                "LICENSE STATE",
                [
                    Para(
                        "enroll, status and checkpoint keep track of consumed runtime so that it survives reboots and cannot be rolled back. Two files hold the state, each signed with an HMAC key that lives inside the TPM. A TPM NV counter, which can only go up, says which file is current: the one whose recorded counter equals the TPM counter."
                    ),
                    Example(
                        "$ r2tpm license enroll lic.json --issuer-key license-issuer-2026=issuer.pub\n$ r2tpm license checkpoint     # periodically, e.g. every 10 min\n$ r2tpm license status         # read-only"
                    ),
                    Bullets(&[
                        "checkpoint adds the TPM-clock time since the last checkpoint, writes the next state to the other file, then increments the counter once. That increment is the commit, so power loss at any moment leaves either the old or the new state, never an older one.",
                        "A restored backup, an edited file, a deleted state or a counter bumped from outside are all detected (exit 4). Missing state with an existing counter fails closed.",
                        "After a TPM reset or restart, --epoch-policy continue (default) keeps counting while the TPM clock is continuous (orderly reboot, resume); a clock that went back after a power cut is rebased (that interval is not counted). rebase never counts across a reset; strict refuses (exit 9). A false clockSafe gives exit 9 unless --allow-unsafe-clock.",
                        "The NV counter and a password-less state key are exempt from dictionary-attack lockout, so power cuts cannot lock the license out.",
                        "enroll on an enrolled device needs --reenroll and confirmation or --force; old state then becomes invalid.",
                    ]),
                ]
            ),
            sec!(
                "STATE FLAGS",
                [Table(
                    &["flag", "default and meaning"],
                    &[
                        &[
                            "--state-dir DIR",
                            "/var/lib/r2tpm (Windows: %ProgramData%\\r2tpm). Holds license-state-a.json and -b.json."
                        ],
                        &["--nv-index INDEX", "0x01800001. NV counter (owner range)."],
                        &[
                            "--state-key HANDLE",
                            "0x81000180. Persistent HMAC key; reused if present."
                        ],
                        &[
                            "--state-key-auth-file F",
                            "Password of the state key (default none)."
                        ],
                        &[
                            "--owner-auth-file F",
                            "enroll: owner password to create key and counter."
                        ],
                        &[
                            "--epoch-policy P",
                            "check/checkpoint: continue (default), rebase or strict."
                        ],
                        &[
                            "--allow-unsafe-clock",
                            "proceed if clockSafe is false; counts only forward clock progress."
                        ],
                        &[
                            "--clock-tolerance S",
                            "check: allowed OS vs TPM clock difference, default 120 s."
                        ],
                        &[
                            "--os-clock-policy P",
                            "check: OS clock set back: warn (default) or restrict."
                        ],
                        &[
                            "--require-idevid",
                            "validate/enroll: fail if the license binds no IDevID."
                        ],
                    ]
                ),]
            ),
            sec!(
                "ENFORCEMENT: license check",
                [
                    Para(
                        "license check is the single question an application asks at start and periodically: may I run? It validates the license, recovers the state, accounts the TPM time not yet checkpointed, compares the OS clock with the TPM clock, and returns one decision. Entitlements are printed only for ALLOW."
                    ),
                    Example(
                        "$ r2tpm license check lic.json \\\n    --issuer-key license-issuer-2026=issuer.pub --checkpoint\n$ echo $?      # 0 allow, 8 expired, 9 restricted, 4 deny"
                    ),
                    Table(
                        &["decision", "exit and meaning"],
                        &[
                            &["ALLOW", "0. Everything passed; run with the entitlements."],
                            &[
                                "EXPIRED",
                                "8. Runtime used up, or the calendar period ended."
                            ],
                            &[
                                "RESTRICTED",
                                "9. Time cannot be trusted now: clockSafe false, strict epoch, clock went back, OS clock set back with --os-clock-policy restrict. Diagnostics only."
                            ],
                            &[
                                "DENY",
                                "4. Invalid or foreign license, tampered or rolled-back state, renewed license (reenroll)."
                            ],
                            &["NOT ENROLLED", "5. No state and no NV counter: run enroll."],
                        ]
                    ),
                    Bullets(&[
                        "Calendar time is never taken from the OS clock alone: r2tpm uses the later of the OS clock and a floor (last observed UTC + TPM time counted since). Setting the clock back cannot reopen an expired window; --time gives trusted time.",
                        "--checkpoint also commits the state for ALLOW and EXPIRED, so consumption is durable.",
                    ]),
                ]
            ),
            sec!(
                "status / checkpoint FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &["generation", "Number of the state; +1 per checkpoint."],
                        &["slot", "Which file is current: a or b."],
                        &[
                            "nv_counter",
                            "Counter value this state was committed with (equals the TPM counter)."
                        ],
                        &[
                            "consumed_ms",
                            "Runtime counted so far. Never reset, not even by a reboot."
                        ],
                        &[
                            "limit_ms, remaining_ms",
                            "From entitlements.runtime_limit_seconds; runtime_expired when remaining is 0."
                        ],
                        &[
                            "epoch_changes",
                            "How often a TPM reset/restart happened between checkpoints."
                        ],
                        &[
                            "uncounted_since_checkpoint_ms",
                            "status: TPM time since the last checkpoint, counted at the next one."
                        ],
                        &[
                            "elapsed_counted_ms",
                            "checkpoint: time added by this checkpoint."
                        ],
                        &[
                            "notes",
                            "E.g. an uncommitted update from an interrupted checkpoint that was ignored."
                        ],
                    ]
                ),]
            ),
            sec!(
                "OUTPUT AND EXIT",
                [Bullets(&[
                    "A table of checks with pass, FAIL, skip or warn, then verdict and the entitlements as canonical JSON. --json prints {valid, license_id, product, checks, entitlements}.",
                    "validate: exit 0 if no check failed, 4 if any did, 2 for usage errors (e.g. a missing --issuer-key). check: see ENFORCEMENT.",
                    "--issuer-key KEY_ID=FILE takes a PEM or DER public key or certificate (ECC P-256). Give it several times to trust several issuer keys; the license's key_id selects one.",
                    "Not yet: Ed25519, IDevID chain verification and the phase-4 recovery modes (docs/licensing.md).",
                ]),]
            ),
        ],
        see_also: &["ek", "idevid", "nv", "clock", "jwt"],
    },
    Topic {
        name: "random",
        aliases: &[],
        kind: Kind::Command,
        summary: "Get random bytes from the TPM's hardware generator",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Ask the TPM's random number generator for bytes. Useful as a high-quality entropy source, for nonces, salts and test data. Nothing is stored in the TPM."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm random -n 16\n9e1c...  (32 hex digits)\n$ r2tpm random -n 4096 -o seed.bin\n$ r2tpm random -n 16 --json"
                )]
            ),
            sec!(
                "OPTIONS",
                [Table(
                    &["flag", "meaning"],
                    &[
                        &[
                            "-n, --bytes N",
                            "Number of bytes, 1 to 1048576. Default 32."
                        ],
                        &[
                            "-o, --output FILE",
                            "Write raw bytes to FILE ('-' for stdout) instead of printing hex. File mode is 0600."
                        ],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Para(
                    "The TPM returns a few bytes per request; r2tpm repeats the request until it has enough. JSON form: {\"random\": \"<hex>\"}."
                )]
            ),
        ],
        see_also: &["quote", "output"],
    },
    Topic {
        name: "pcr",
        aliases: &[],
        kind: Kind::Command,
        summary: "Read and extend Platform Configuration Registers",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "PCRs record what software has run since boot. Each can only be extended: new value = hash(old value || data). So a PCR's value is a fingerprint of everything extended into it, in order. Firmware and the OS extend PCRs 0-15 during boot; PCRs 16 and 23 are free for applications."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm pcr read --index 0,7\n$ r2tpm pcr list --bank sha1\n$ r2tpm pcr extend --index 16 --digest <64 hex digits>"
                )]
            ),
            sec!(
                "COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &[
                            "bank",
                            "Hash algorithm of the register set (sha1, sha256, sha384, sha512). A TPM can keep several banks."
                        ],
                        &["index", "PCR number 0-23."],
                        &[
                            "value",
                            "Current register value, hex. All zeros means never extended since reset."
                        ],
                    ]
                ),]
            ),
            sec!(
                "EXTENDING",
                [Bullets(&[
                    "The digest must match the bank: 32 bytes (64 hex digits) for sha256.",
                    "Extending PCRs 0-15 changes measured-boot state until reboot and cannot be undone; you are asked to confirm, or pass --force.",
                    "Use 16 or 23 for experiments.",
                ]),]
            ),
        ],
        see_also: &["quote", "handles"],
    },
    Topic {
        name: "key",
        aliases: &[],
        kind: Kind::Command,
        summary: "Create, list, show and delete TPM keys",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Keys live inside the TPM; the private part never leaves. key create makes a key under the owner hierarchy and stores it at a persistent handle so later commands can use it with --key HANDLE."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm key create --alg ecc-p256 --persist 0x81000001\n$ r2tpm key list\n$ r2tpm key show 0x81000001 --plain > key.pem\n$ r2tpm key delete 0x81000001"
                )]
            ),
            sec!(
                "KEY TYPES",
                [Table(
                    &["alg", "can do"],
                    &[
                        &[
                            "rsa2048",
                            "sign (RSASSA), encrypt/decrypt (OAEP, SHA-256; up to 190 bytes)"
                        ],
                        &["ecc-p256", "sign (ECDSA)"],
                        &[
                            "aes128, aes256",
                            "encrypt/decrypt (CFB mode, random IV prepended)"
                        ],
                    ]
                ),]
            ),
            sec!(
                "key list COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &["handle", "Where the key lives (see: r2tpm docs handles)."],
                        &[
                            "kind",
                            "persistent (stored) or transient (loaded; only with --all)."
                        ],
                        &["alg", "Key type, e.g. rsa2048, ecc-p256, aes128."],
                        &[
                            "name",
                            "The TPM's cryptographic name of the key: hash algorithm id (000b = SHA-256) followed by the hash of its public definition. A stable fingerprint."
                        ],
                    ]
                ),]
            ),
            sec!(
                "key show FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &[
                            "can_sign / can_decrypt",
                            "What the key's attributes permit."
                        ],
                        &[
                            "restricted",
                            "true for keys limited to special uses (storage parents, attestation keys)."
                        ],
                        &[
                            "public_key_pem",
                            "The public key; share it freely. --plain prints only this."
                        ],
                    ]
                ),]
            ),
            sec!(
                "SAFETY",
                [Bullets(&[
                    "--persist is required and must be a free handle in 0x81000000-0x817fffff.",
                    "key delete asks you to type 'yes'; without a terminal it needs --force.",
                    "Protect a key with a password: --key-auth-file FILE at creation, --auth-file FILE at use.",
                ]),]
            ),
        ],
        see_also: &["sign", "encrypt", "handles", "hierarchies"],
    },
    Topic {
        name: "ek",
        aliases: &["endorsement"],
        kind: Kind::Command,
        summary: "Endorsement keys and their manufacturer certificates",
        sections: &[
            sec!(
                "PURPOSE",
                [
                    Para(
                        "The Endorsement Key (EK) is the TPM's permanent identity: a key derived from a secret seed fixed at manufacture. The manufacturer usually stores a certificate for it in NV, proving 'this EK belongs to a genuine TPM'. Remote services use the EK to recognise a real TPM before trusting its attestation."
                    ),
                    Para(
                        "The EK is restricted to decrypting credentials; it is never used to sign ordinary data."
                    ),
                ]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm ek list\n$ r2tpm ek show\n$ r2tpm ek show 0x81010001 --json\n$ r2tpm ek create --alg rsa2048 --persist 0x81010001"
                )]
            ),
            sec!(
                "ek list COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &[
                            "handle",
                            "Persistent handle of the EK, or '-' when only a certificate was found and the key is not stored."
                        ],
                        &[
                            "alg",
                            "rsa2048 or ecc-p256 (or the algorithm of the certificate)."
                        ],
                        &[
                            "name",
                            "The key's TPM name (fingerprint); '-' for a certificate without a stored key."
                        ],
                        &[
                            "certificate",
                            "NV index holding the matching manufacturer certificate, or '-'. Key and certificate are matched by comparing public keys."
                        ],
                    ]
                ),]
            ),
            sec!(
                "ek create",
                [
                    Para(
                        "Derives the EK from the endorsement seed using the TCG default template. The result is always the same for a given TPM, so creating it is safe and repeatable; without --persist it exists only for the command and is flushed. With --persist HANDLE it is stored (0x81010001 is the conventional RSA slot, 0x81010002 for ECC). The keys match those produced by tpm2-tools' tpm2_createek."
                    ),
                    Bullets(&[
                        "--endorsement-auth-file FILE: endorsement hierarchy password, if set.",
                        "--owner-auth-file FILE: owner password, needed to persist.",
                        "ecc-p384 is not supported yet."
                    ]),
                ]
            ),
            sec!(
                "WHERE TO LOOK",
                [Para(
                    "ek looks for persistent keys in 0x81010000-0x8101ffff and certificates in NV 0x01c00000-0x01c0ffff. A TPM with no persisted EK still shows its certificate if one is stored."
                ),]
            ),
        ],
        see_also: &["cert", "idevid", "handles", "hierarchies"],
    },
    Topic {
        name: "idevid",
        aliases: &["iak"],
        kind: Kind::Command,
        summary: "Manufacturer device-identity keys (IDevID / IAK)",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Some devices are provisioned at the factory with a device identity (IEEE 802.1AR IDevID) and an initial attestation key (IAK), each with a certificate. Unlike the EK, these identify the whole device, not just the chip. Many TPMs have none; then the list is empty."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm idevid list\n$ r2tpm idevid show 0x81020000"
                )]
            ),
            sec!(
                "COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &[
                            "handle",
                            "Persistent handle of the key, or '-' if only a certificate exists."
                        ],
                        &["alg", "Key algorithm."],
                        &["name", "TPM name (fingerprint) of the key."],
                        &[
                            "certificate",
                            "NV index of the matching certificate, or '-'."
                        ],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Para(
                    "The exact handles and NV indexes are assigned by the device vendor under the TCG specification. r2tpm scans persistent handles 0x81020000-0x8102ffff and NV 0x01c90000-0x01c9ffff; these ranges are best-effort and not yet verified. Use nv list and key list --all to look elsewhere."
                ),]
            ),
        ],
        see_also: &["ek", "cert", "nv"],
    },
    Topic {
        name: "cert",
        aliases: &["certificates"],
        kind: Kind::Command,
        summary: "X.509 certificates stored in TPM NV",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Manufacturers store certificates (EK, IDevID) in NV indexes. cert finds the ones that parse as X.509 and lets you export them as PEM or DER for verification elsewhere."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm cert list\n$ r2tpm cert show 0x01c00002 -o ek.pem\n$ r2tpm cert show 0x01c00002 --format der -o ek.der\n$ openssl x509 -in ek.pem -noout -text"
                )]
            ),
            sec!(
                "cert list COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &["index", "NV index holding the certificate."],
                        &[
                            "subject",
                            "Who the certificate is for ('(empty)' is normal for EK certificates; the TPM details are in extensions)."
                        ],
                        &["issuer", "Who signed it (the manufacturer's CA)."],
                        &["not_after", "Expiry date, YYYY-MM-DD."],
                        &["key", "Algorithm and size of the certified public key."],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Bullets(&[
                    "Scanned ranges: NV 0x01c00000-0x01c0ffff and 0x01c90000-0x01c9ffff.",
                    "Indexes needing a policy or password are skipped.",
                    "Not every TPM has certificates; simulators have none."
                ]),]
            ),
        ],
        see_also: &["ek", "idevid", "nv"],
    },
    Topic {
        name: "nv",
        aliases: &["nvram"],
        kind: Kind::Command,
        summary: "Non-volatile storage indexes: list, read, write, define, undefine",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "NV storage holds small named blobs inside the TPM that survive reboot: certificates, counters, secrets that should be tied to this chip. An NV index is defined once (with a size) and then read and written."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm nv list\n$ r2tpm nv define 0x01000010 --size 64\n$ echo -n hello | r2tpm nv write 0x01000010 -i -\n$ r2tpm nv read 0x01000010 -o data.bin\n$ r2tpm nv undefine 0x01000010"
                )]
            ),
            sec!(
                "nv list COLUMNS",
                [Table(
                    &["column", "meaning"],
                    &[
                        &["index", "The NV index (see: r2tpm docs handles)."],
                        &[
                            "type",
                            "ordinary (plain data), counter, bits, extend, pin-fail or pin-pass."
                        ],
                        &["size", "Capacity in bytes."],
                        &[
                            "written",
                            "false until data has been written; unwritten indexes cannot be read."
                        ],
                        &[
                            "attributes",
                            "Who may read/write and how: ownerread/ownerwrite (owner password), authread/authwrite (the index's own password), ppread/ppwrite (platform), policyread/policywrite (needs a policy), no_da (exempt from lockout), platformcreate (made by firmware), writelocked/readlocked."
                        ],
                    ]
                ),]
            ),
            sec!(
                "DEFINE, WRITE, UNDEFINE",
                [Bullets(&[
                    "define creates an ordinary index readable and writable by the owner or by the index password (--index-auth-file). --dry-run shows what would happen without changing the TPM. Range 0x01000000-0x01bfffff, size 1-2048.",
                    "write needs the data to fit the index; --auth-file is the password of the index (or of the owner).",
                    "read of a defined but never written index fails with 'not found'. Reading returns the whole index; unwritten bytes are zero.",
                    "undefine deletes the index and its data permanently: confirmation or --force.",
                ]),]
            ),
            sec!(
                "COUNTERS",
                [
                    Para(
                        "A counter is an 8-byte NV index that can only go up, one step at a time. Nothing, not even the owner, can set it back or lower it. Use it for rollback protection (store the number with your data, refuse data with an older number) and for counting events."
                    ),
                    Example(
                        "$ r2tpm nv counter define 0x01000020\n$ r2tpm nv counter increment 0x01000020\nindex  0x01000020\nvalue  1\n$ r2tpm nv counter read 0x01000020 --json"
                    ),
                    Bullets(&[
                        "define makes the counter (8 bytes, owner or index password). A fresh counter has no value yet: read says 'never been written' until the first increment.",
                        "increment adds one and prints the new value. Anyone with the write password can increment; nobody can decrease.",
                        "Deleting and re-defining does not restart at 0: the TPM starts the new counter above every counter value it has ever held, so a reset cannot be used to replay old numbers.",
                        "nv write on a counter is refused (exit 2); nv list shows type 'counter'.",
                    ]),
                ]
            ),
        ],
        see_also: &["cert", "handles", "hierarchies"],
    },
    Topic {
        name: "hash",
        aliases: &[],
        kind: Kind::Command,
        summary: "Compute a hash with the TPM",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Hash a file or standard input using the TPM's hash engine. The result equals sha256sum and friends; it is mainly useful to check the TPM works, and sign and verify use the same step."
                )]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ echo -n abc | r2tpm hash\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n$ r2tpm hash -i big.iso --alg sha384 --json"
                )]
            ),
            sec!(
                "OPTIONS",
                [Table(
                    &["flag", "meaning"],
                    &[
                        &["-i, --input FILE", "Input ('-' for stdin, the default)."],
                        &["--alg", "sha1, sha256 (default), sha384 or sha512."]
                    ]
                )]
            ),
            sec!(
                "NOTES",
                [Para(
                    "Input over 1 KiB is hashed with a TPM hash sequence automatically. The whole input is read into memory."
                )]
            ),
        ],
        see_also: &["sign", "random"],
    },
    Topic {
        name: "encrypt",
        aliases: &["decrypt"],
        kind: Kind::Command,
        summary: "Encrypt and decrypt data with a TPM key",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Encrypt data so that only this TPM can decrypt it. The key never leaves the chip, so ciphertext is useless on any other machine."
                )]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm encrypt --key 0x81000002 -i secret.txt -o secret.enc\n$ r2tpm decrypt --key 0x81000002 -i secret.enc\n$ r2tpm encrypt --key 0x81000003 -i big.bin -o big.enc"
                )]
            ),
            sec!(
                "BY KEY TYPE",
                [Table(
                    &["key", "method", "limits"],
                    &[
                        &[
                            "rsa2048",
                            "RSA-OAEP with SHA-256, empty label. Interoperable with OpenSSL.",
                            "At most 190 bytes of input."
                        ],
                        &[
                            "aes128 / aes256",
                            "AES in CFB mode. Output = 16-byte random IV followed by ciphertext.",
                            "No size limit (input is held in memory)."
                        ],
                        &["ecc-p256", "Not possible: ECC keys here only sign.", ""],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Bullets(&[
                    "--auth-file FILE supplies the key's password if it has one.",
                    "Output goes to stdout by default (binary): use -o or redirect.",
                    "Decrypting with the wrong key or damaged data fails with exit 4."
                ])]
            ),
        ],
        see_also: &["key", "sign", "hierarchies"],
    },
    Topic {
        name: "sign",
        aliases: &["verify"],
        kind: Kind::Command,
        summary: "Sign data with a TPM key and verify signatures",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "Prove that data was approved by a key that lives in this TPM. The TPM hashes the input, then signs the hash with RSASSA (RSA keys) or ECDSA (ECC keys)."
                )]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ r2tpm sign --key 0x81000001 -i msg -o msg.sig\n$ r2tpm verify --key 0x81000001 -i msg --signature msg.sig\nvalid\n$ r2tpm sign --key 0x81000001 -i msg --format der -o msg.der\n$ r2tpm key show 0x81000001 --plain > key.pem\n$ openssl dgst -sha256 -verify key.pem -signature msg.der msg"
                )]
            ),
            sec!(
                "OPTIONS",
                [Table(
                    &["flag", "meaning"],
                    &[
                        &[
                            "--key HANDLE",
                            "Persistent key with the sign attribute (see key show)."
                        ],
                        &["--hash", "sha1, sha256 (default), sha384, sha512."],
                        &[
                            "--format tpm|der",
                            "tpm: the TPM's own signature structure (default; what verify reads). der: RSA raw signature or ECDSA DER, usable by OpenSSL."
                        ],
                        &["--auth-file FILE", "The key's password, if any."],
                    ]
                ),]
            ),
            sec!(
                "RESULT",
                [Para(
                    "verify prints 'valid' and exits 0, or prints 'invalid' and exits 4. Keys that cannot sign (AES, restricted keys) are rejected with exit 2."
                )]
            ),
        ],
        see_also: &["key", "quote", "hash"],
    },
    Topic {
        name: "quote",
        aliases: &["attestation"],
        kind: Kind::Command,
        summary: "Signed attestation of PCR values",
        sections: &[
            sec!(
                "PURPOSE",
                [Para(
                    "A quote is the TPM's signed statement 'these PCRs had these values, and I was asked with this nonce'. A remote verifier uses it to check what software booted, without trusting the operating system."
                ),]
            ),
            sec!(
                "USAGE",
                [Example(
                    "$ NONCE=$(openssl rand -hex 16)      # chosen by the verifier\n$ r2tpm quote --key 0x81000001 --pcr 0,1,7 --nonce $NONCE \\\n    --attest-out q.att --signature-out q.sig\n$ r2tpm verify --key 0x81000001 -i q.att --signature q.sig\nvalid"
                )]
            ),
            sec!(
                "OUTPUT FIELDS",
                [Table(
                    &["field", "meaning"],
                    &[
                        &[
                            "pcrs, pcr_values",
                            "Which registers were quoted and their values (index=value)."
                        ],
                        &[
                            "pcr_digest",
                            "Hash of the quoted values, as signed by the TPM. r2tpm checks it against the values it read and warns if they changed meanwhile."
                        ],
                        &[
                            "nonce",
                            "The anti-replay value you supplied, echoed back from the signed data."
                        ],
                        &[
                            "clock_ms, reset_count, restart_count",
                            "TPM clock and reboot counters. For keys that are not restricted the TPM obfuscates these; use a restricted attestation key for real values."
                        ],
                        &["firmware", "Firmware version word, signed into the quote."],
                        &["signer_name", "Name (fingerprint) of the signing key."],
                        &[
                            "attest, signature",
                            "Hex of the signed data and its signature."
                        ],
                    ]
                ),]
            ),
            sec!(
                "NOTES",
                [Bullets(&[
                    "Always pass a fresh --nonce from the verifier; without one a quote can be replayed (a warning is printed).",
                    "--attest-out and --signature-out save the evidence so verify, or a remote service, can check it later.",
                    "--bank selects the PCR bank (default sha256); --hash the signature hash.",
                ]),]
            ),
        ],
        see_also: &["pcr", "key", "sign", "ek"],
    },
];

// ---------------------------------------------------------------- lookup

pub fn find(name: &str) -> Option<&'static Topic> {
    let n = name.to_ascii_lowercase();
    TOPICS
        .iter()
        .find(|t| t.name == n || t.aliases.contains(&n.as_str()))
}

/// Closest topic names for a typo (substring or shared prefix).
pub fn suggest(name: &str) -> Vec<&'static str> {
    let n = name.to_ascii_lowercase();
    TOPICS
        .iter()
        .filter(|t| {
            t.name.contains(&n) || n.contains(t.name) || t.name.starts_with(&n[..n.len().min(2)])
        })
        .map(|t| t.name)
        .collect()
}

// ----------------------------------------------------------- text rendering

pub struct Style {
    pub width: usize,
    pub bold: bool,
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for w in text.split_whitespace() {
        if !cur.is_empty() && cur.chars().count() + 1 + w.chars().count() > width {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(w);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn heading(out: &mut String, s: &Style, text: &str) {
    if s.bold {
        let _ = writeln!(out, "\x1b[1m{text}\x1b[0m");
    } else {
        let _ = writeln!(out, "{text}");
    }
}

fn table_row(out: &mut String, pad: &str, w: &[usize], cells: &[String]) {
    let wrapped: Vec<Vec<String>> = cells
        .iter()
        .enumerate()
        .map(|(i, c)| wrap(c, w[i]))
        .collect();
    let height = wrapped.iter().map(Vec::len).max().unwrap_or(1).max(1);
    for n in 0..height {
        let mut line = String::new();
        for (i, col) in wrapped.iter().enumerate() {
            let cell = col.get(n).map(String::as_str).unwrap_or("");
            let _ = write!(line, "{cell:<width$}", width = w[i]);
            if i + 1 < w.len() {
                line.push_str("  ");
            }
        }
        let _ = writeln!(out, "{pad}{}", line.trim_end());
    }
}

/// Aligned table; columns shrink (widest first) to fit the width and every cell wraps.
fn text_table(out: &mut String, s: &Style, indent: usize, headers: &[&str], rows: &[Vec<String>]) {
    let cols = headers.len();
    let mut w: Vec<usize> = (0..cols).map(|i| headers[i].chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            w[i] = w[i].max(c.chars().count());
        }
    }
    let avail = s.width.saturating_sub(indent + 2 * (cols - 1));
    while w.iter().sum::<usize>() > avail {
        let (i, widest) = w
            .iter()
            .enumerate()
            .max_by_key(|(_, x)| **x)
            .map(|(i, x)| (i, *x))
            .unwrap();
        if widest <= 12 {
            break;
        }
        w[i] -= 1;
    }
    let pad = " ".repeat(indent);
    table_row(
        out,
        &pad,
        &w,
        &headers.iter().map(|h| h.to_string()).collect::<Vec<_>>(),
    );
    let _ = writeln!(
        out,
        "{pad}{}",
        "-".repeat(w.iter().sum::<usize>() + 2 * (cols - 1))
    );
    for r in rows {
        table_row(out, &pad, &w, r);
    }
}

fn rows_of(rows: &[&[&str]]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|r| r.iter().map(|c| c.to_string()).collect())
        .collect()
}

fn text_block(out: &mut String, s: &Style, b: &Block) {
    match b {
        Para(t) => {
            for l in wrap(t, s.width - 2) {
                let _ = writeln!(out, "  {l}");
            }
            out.push('\n');
        }
        Example(t) => {
            for l in t.lines() {
                let _ = writeln!(out, "    {l}");
            }
            out.push('\n');
        }
        Bullets(items) => {
            for i in *items {
                let lines = wrap(i, s.width - 6);
                for (n, l) in lines.iter().enumerate() {
                    let _ = writeln!(out, "  {}{l}", if n == 0 { "- " } else { "  " });
                }
            }
            out.push('\n');
        }
        Table(h, rows) => {
            text_table(out, s, 2, h, &rows_of(rows));
            out.push('\n');
        }
    }
}

pub fn render_text(t: &Topic, s: &Style) -> String {
    let mut out = String::new();
    let kind = if t.kind == Kind::Command {
        "command"
    } else {
        "concept"
    };
    heading(&mut out, s, &format!("{} ({kind})", t.name.to_uppercase()));
    let _ = writeln!(out, "{}\n", t.summary);
    for sec in t.sections {
        heading(&mut out, s, sec.title);
        for b in sec.blocks {
            text_block(&mut out, s, b);
        }
    }
    if !t.see_also.is_empty() {
        heading(&mut out, s, "SEE ALSO");
        let list: Vec<String> = t
            .see_also
            .iter()
            .map(|n| format!("r2tpm docs {n}"))
            .collect();
        for l in wrap(&list.join(" | "), s.width - 2) {
            let _ = writeln!(out, "  {l}");
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "  Also: man r2tpm-{}  |  r2tpm {} --help",
        t.name, t.name
    );
    out
}

pub fn render_index(s: &Style) -> String {
    let mut out = String::new();
    heading(&mut out, s, "R2TPM DOCUMENTATION");
    out.push_str("Explains each command, the concepts behind it, and every printed table.\n\n");
    for (title, kind) in [("COMMANDS", Kind::Command), ("CONCEPTS", Kind::Concept)] {
        heading(&mut out, s, title);
        let rows: Vec<Vec<String>> = TOPICS
            .iter()
            .filter(|t| t.kind == kind)
            .map(|t| {
                let a = if t.aliases.is_empty() {
                    String::new()
                } else {
                    format!("  (also: {})", t.aliases.join(", "))
                };
                vec![t.name.to_string(), format!("{}{a}", t.summary)]
            })
            .collect();
        text_table(&mut out, s, 2, &["topic", "about"], &rows);
        out.push('\n');
    }
    heading(&mut out, s, "HOW TO READ");
    out.push_str("  r2tpm docs TOPIC        show a topic here, e.g.  r2tpm docs slots\n");
    out.push_str("  r2tpm docs TOPIC --man  print the same page as a man page (roff)\n");
    out.push_str("  man r2tpm               after: make man install   (pages for every topic)\n");
    out.push_str("  r2tpm COMMAND --help    flags of one command\n");
    out
}

// ------------------------------------------------------------- man pages

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn esc(s: &str) -> String {
    let mut o = s.replace('\\', "\\e").replace('-', "\\-");
    if o.starts_with('.') || o.starts_with('\'') {
        o.insert_str(0, "\\&");
    }
    o
}

fn man_head(name: &str, section: u8) -> String {
    format!(
        ".TH \"{}\" \"{section}\" \"\" \"r2tpm {VERSION}\" \"r2tpm Manual\"\n",
        name.to_uppercase().replace('-', "\\-")
    )
}

fn man_table(out: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    let cap: Vec<String> = headers.iter().map(|h| esc(h)).collect();
    let _ = writeln!(out, ".PP\n.I {}", cap.join(" \\(em "));
    for r in rows {
        let rest: Vec<String> = r[1..]
            .iter()
            .filter(|c| !c.is_empty())
            .map(|c| esc(c))
            .collect();
        let _ = writeln!(out, ".TP\n.B {}\n{}", esc(&r[0]), rest.join(" \\(em "));
    }
}

fn man_block(out: &mut String, b: &Block) {
    match b {
        Para(t) => {
            let _ = writeln!(out, ".PP\n{}", esc(t));
        }
        Example(t) => {
            let _ = writeln!(out, ".PP\n.nf\n.RS 4");
            for l in t.lines() {
                let _ = writeln!(out, "{}", esc(l));
            }
            let _ = writeln!(out, ".RE\n.fi");
        }
        Bullets(items) => {
            for i in *items {
                let _ = writeln!(out, ".IP \\(bu 2\n{}", esc(i));
            }
        }
        Table(h, rows) => man_table(out, h, &rows_of(rows)),
    }
}

fn man_see_also(out: &mut String, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let _ = writeln!(out, ".SH SEE ALSO");
    let parts: Vec<String> = names
        .iter()
        .map(|n| {
            format!(
                ".BR {} ({})",
                esc(n),
                if n == "r2tpm" || is_command(n) { 1 } else { 7 }
            )
        })
        .collect();
    let _ = writeln!(out, "{}", parts.join(",\n"));
}

fn is_command(page: &str) -> bool {
    page.strip_prefix("r2tpm-")
        .and_then(find)
        .is_some_and(|t| t.kind == Kind::Command)
}

pub fn man_section(t: &Topic) -> u8 {
    if t.kind == Kind::Command { 1 } else { 7 }
}

pub fn render_man(t: &Topic) -> String {
    let page = format!("r2tpm-{}", t.name);
    let mut out = format!(
        ".\\\" Generated by `r2tpm docs --man-dir`; edit src/docs.rs instead.\n{}",
        man_head(&page, man_section(t))
    );
    let _ = writeln!(out, ".SH NAME\n{} \\- {}", esc(&page), esc(t.summary));
    for sec in t.sections {
        let _ = writeln!(out, ".SH {}", sec.title.to_uppercase().replace('-', "\\-"));
        for b in sec.blocks {
            man_block(&mut out, b);
        }
    }
    let mut see: Vec<String> = t.see_also.iter().map(|n| format!("r2tpm-{n}")).collect();
    see.push("r2tpm".into());
    man_see_also(&mut out, &see);
    out
}

pub fn render_man_main() -> String {
    let mut out =
        String::from(".\\\" Generated by `r2tpm docs --man-dir`; edit src/docs.rs instead.\n");
    out.push_str(&man_head("r2tpm", 1));
    out.push_str(".SH NAME\nr2tpm \\- work with a TPM 2.0 from the command line\n");
    out.push_str(".SH SYNOPSIS\n.B r2tpm\n[\\fIOPTIONS\\fR] \\fICOMMAND\\fR [\\fIARGS\\fR]\n.br\n.B r2tpm docs\n[\\fITOPIC\\fR]\n");
    out.push_str(".SH DESCRIPTION\n.PP\nr2tpm lists a TPM's endorsement keys, certificates and storage, creates and uses keys, and produces attestation quotes, without linking any TPM software stack. Every command below has its own manual page, and the concept pages explain the vocabulary and the columns of the printed tables.\n");
    out.push_str(".SH GLOBAL OPTIONS\n");
    man_table(
        &mut out,
        &["option", "meaning"],
        &rows_of(&[
            &[
                "--device PATH",
                "TPM device node, or tcp:HOST:PORT for a simulator. Environment: R2TPM_DEVICE.",
            ],
            &["--json", "Machine-readable JSON output."],
            &["--plain", "Tab-separated, one record per line."],
            &["-q, --quiet", "Suppress non-essential messages."],
            &["-d, --debug", "Print command and response codes to stderr."],
            &[
                "--no-input",
                "Never prompt; fail if confirmation is needed.",
            ],
            &["-h, --help; -V, --version", "Help and version."],
        ]),
    );
    for (title, kind) in [("COMMANDS", Kind::Command), ("CONCEPTS", Kind::Concept)] {
        let _ = writeln!(out, ".SH {title}");
        let rows: Vec<Vec<String>> = TOPICS
            .iter()
            .filter(|t| t.kind == kind)
            .map(|t| {
                vec![
                    format!("r2tpm-{}({})", t.name, man_section(t)),
                    t.summary.to_string(),
                ]
            })
            .collect();
        for r in rows {
            let _ = writeln!(out, ".TP\n.B {}\n{}", esc(&r[0]), esc(&r[1]));
        }
    }
    if let Some(t) = find("exit-codes") {
        let _ = writeln!(out, ".SH EXIT STATUS");
        for sec in t.sections.iter().filter(|s| s.title == "EXIT STATUS") {
            for b in sec.blocks {
                man_block(&mut out, b);
            }
        }
    }
    let see: Vec<String> = TOPICS.iter().map(|t| format!("r2tpm-{}", t.name)).collect();
    man_see_also(&mut out, &see);
    out
}

/// Write r2tpm.1 and one page per topic into `dir`.
pub fn write_man_pages(dir: &std::path::Path) -> std::io::Result<Vec<String>> {
    std::fs::create_dir_all(dir)?;
    let mut written = vec!["r2tpm.1".to_string()];
    std::fs::write(dir.join("r2tpm.1"), render_man_main())?;
    for t in TOPICS {
        let f = format!("r2tpm-{}.{}", t.name, man_section(t));
        std::fs::write(dir.join(&f), render_man(t))?;
        written.push(f);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn every_cli_command_has_a_topic() {
        for c in crate::cli::Cli::command().get_subcommands() {
            let n = c.get_name();
            if n == "docs" || n == "help" {
                continue;
            }
            assert!(
                find(n).is_some_and(|t| t.kind == Kind::Command),
                "command '{n}' has no docs topic"
            );
        }
    }

    #[test]
    fn names_unique_and_references_resolve() {
        let mut seen = std::collections::HashSet::new();
        for t in TOPICS {
            for n in std::iter::once(&t.name).chain(t.aliases) {
                assert!(seen.insert(*n), "duplicate topic name or alias '{n}'");
            }
            for s in t.see_also {
                assert!(find(s).is_some(), "{} refers to unknown topic {s}", t.name);
            }
        }
    }

    #[test]
    fn tables_are_rectangular() {
        for t in TOPICS {
            for s in t.sections {
                for b in s.blocks {
                    if let Table(h, rows) = b {
                        for r in *rows {
                            assert_eq!(
                                r.len(),
                                h.len(),
                                "{}: row {:?} has wrong column count",
                                t.name,
                                r[0]
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn rendering_fits_the_width() {
        let s = Style {
            width: 80,
            bold: false,
        };
        for t in TOPICS {
            for line in render_text(t, &s).lines() {
                assert!(
                    line.chars().count() <= 80,
                    "{}: line too long: {line}",
                    t.name
                );
            }
        }
        assert!(render_index(&s).contains("slots"));
    }

    #[test]
    fn man_pages_are_well_formed() {
        let m = render_man(find("slots").unwrap());
        assert!(m.contains(".TH \"R2TPM\\-SLOTS\" \"1\""));
        assert!(m.contains(".SH NAME"));
        assert!(m.contains("range_start"));
        let main = render_man_main();
        assert!(main.contains("r2tpm\\-slots(1)") && main.contains("r2tpm\\-handles(7)"));
        for l in m.lines().chain(main.lines()) {
            assert!(!l.starts_with("'"), "line starts with apostrophe: {l}");
        }
    }

    #[test]
    fn unknown_topic_gets_suggestions() {
        assert!(find("nonsense").is_none());
        assert!(suggest("slot").contains(&"slots"));
        assert_eq!(find("transient").unwrap().name, "handles");
    }
}
