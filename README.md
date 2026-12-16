<p align="center">
  <a href="https://github.com/lupaxa-workstation-toolbox">
    <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/organisations/workstation-toolbox/readme-logo.png" alt="Workstation Toolbox" />
  </a>
</p>

<h1 align="center">Keyring Doctor</h1>

Read-only diagnostics for local GPG and age keys. Keyring Doctor looks for
expired keys, weak algorithms, questionable trust, insecure permissions, and
forgotten copies of secret keys.

It does not modify, delete, revoke, or renew keys. It does not contact a
keyserver or the network. It never prints private key material.

## Requirements

- Python 3.11 or newer
- macOS or Linux
- GnuPG (`gpg`) for GPG checks
- [age](https://github.com/FiloSottile/age) (`age` and `age-keygen`) for age checks

age is not a Python package. The `age` system package provides both `age`
and `age-keygen`. A missing tool is skipped unless you ask for that side
with `--gpg` or `--age`. Identity files are still inspected when `age`
itself is absent.

## Install

```bash
pip install lupaxa-keyring-doctor
keyring-doctor --help
```

## Install Age

macOS, with Homebrew:

```bash
brew install age
```

Debian and Ubuntu:

```bash
sudo apt install age
```

Fedora:

```bash
sudo dnf install age
```

Other systems are listed in the [age installation notes](https://github.com/FiloSottile/age#installation).

GnuPG is the separate `gnupg` package: `brew install gnupg` on macOS, or
`sudo apt install gnupg` on Debian and Ubuntu.

## Quick Start

```bash
keyring-doctor
keyring-doctor --gpg
keyring-doctor --age
keyring-doctor --verbose
keyring-doctor --json
keyring-doctor --quiet
keyring-doctor --strict
keyring-doctor --expiry-days 30
keyring-doctor --scan ~/backups
keyring-doctor --gnupg-home ~/.gnupg-work --identity ~/keys/age.txt
keyring-doctor --revocation-cert ~/offline/revocations
keyring-doctor --explain
```

With no `--gpg` or `--age` flag, both stores are inspected. `--scan`,
`--gnupg-home`, `--identity`, and `--revocation-cert` may be repeated.
`--expiry-days` defaults to 30. `--strict` counts every warning as a failure.

The default GnuPG home is `GNUPGHOME` or `~/.gnupg`. Extra homes are
inspected as well, and a missing directory is not created. Age looks in
`$XDG_CONFIG_HOME/age` (or `~/.config/age`) and in `~/.age`. `--identity`
points at a live age file or directory, so a scan does not treat it as a
forgotten backup. A plugin identity (`AGE-PLUGIN-…`) is accepted and is not
passed to `age-keygen`. `--revocation-cert` points at an offline certificate
file or directory. A non-empty file whose name contains the key fingerprint
counts, as does the only non-empty `.rev` file when there is one secret key.
The certificate contents are not printed.

## What it Checks

| Check                           | GPG | age     |
| ------------------------------- | --- | ------- |
| Expired keys                    | Yes | —       |
| Keys approaching expiry         | Yes | —       |
| Signing keys that never expire  | Yes | —       |
| Insecure file permissions       | Yes | Yes     |
| Incorrect directory permissions | Yes | Yes     |
| Access control lists            | Yes | Yes     |
| Trust and validity              | Yes | —       |
| Weak or legacy algorithms       | Yes | —       |
| Hash and cipher preferences     | Yes | —       |
| Duplicate identities            | Yes | Yes     |
| Revoked keys                    | Yes | —       |
| Missing revocation certificates | Yes | —       |
| Expired subkeys                 | Yes | —       |
| Exposed private key files       | Yes | Yes     |
| Invalid key formats             | Yes | Yes     |
| Plugin identities               | —   | Yes     |
| Orphaned key material           | Yes | Limited |
| Forgotten key backups           | Yes | Yes     |

Age identities have no expiry, revocation, or trust metadata. Those checks
cover how the files are stored.

GPG is read with `gpg --list-secret-keys` and `gpg --list-keys`, both
`--with-colons`. Hash and cipher preferences come from an armored public-key
export passed to `gpg --list-packets`. The commands use
`--no-auto-check-trustdb` and `--lock-never`, and GnuPG is not run when a
home directory does not exist yet.

Public keys are checked for expiry, revocation, weak algorithms, and
ultimate ownertrust. Ultimate ownertrust on a public key whose secret half
you do not hold is a warning. A secret key that is not ultimate ownertrust
is a warning too. A secret signing key that never expires is a warning.
Other people's public keys that never expire are not.

RSA below 2048 bits, DSA, ElGamal, and an MD5 preference are failures. RSA
below 3072 bits, and a preference for SHA-1, 3DES, CAST5, IDEA, or Blowfish,
are warnings. A file or directory that is already mode 0600 or 0700 fails
when an access control list still grants someone else access.

## Output

Each check is `PASS`, `WARN`, `FAIL`, or `SKIP`. On a terminal those labels
are green, yellow, red, and grey. Set `NO_COLOR` or `NO_COLOUR` to turn the
colour off. JSON is never coloured. A summary gives the counts.
`--quiet` hides passes and skips. `--verbose` adds the key id, user id,
algorithm, and creation date, or the file path:

```text
[WARN] SHA-1 is a preferred hash (DDDDDDDDEEEEEEEE — Alice <alice@example.com>, ed25519, created 2023-11-14)
```

A subkey is labelled as a subkey of its primary key. A duplicated address is
one line listing each key id and algorithm. `--explain` adds a reason and a
fix under each warning and failure. `--json` prints one document with the
version, summary, and checks. `changed` is always false.

> **Note:** Paths, user ids, and public key ids can appear in the report.
> Secret key blocks and age secret lines are removed even if a message
> would have included them.

## Exit Codes

| Code | Meaning                    |
| ---- | -------------------------- |
| 0    | All checks passed          |
| 1    | Warnings detected          |
| 2    | Security failures detected |
| 3    | Diagnostic execution error |

Skipped checks do not change a successful exit. `--strict` turns warnings
into failures, so the exit code is 2 when any warning remains. A usage
error, including `--verbose` together with `--quiet`, also exits 3.

## Development

```bash
make init
make python-install-dev
make python-check
```

<a href="https://github.com/the-lupaxa-project">
  <img src="https://raw.githubusercontent.com/the-lupaxa-project/brand-assets/master/logos/components/footer-for-child-orgs.svg" alt="The Lupaxa Project Footer" width="100%" />
</a>
