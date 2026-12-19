# Thor — The Nord Package Manager

Thor provides native package management for NordOS.

## Architecture

- Thor manages native package transactions.
- Heimdall coordinates software and system maintenance.
- Nord User API manages user-facing application identities.
- Executable payloads belong in Application Space.
- User Space contains non-executable application objects.

## Development status

Thor supports inspecting, building and verifying native `.npkg`
packages, exact-version dependency planning, transaction staging and
review, and installed-package inventory. The NordOS development VM
also exercises authorized installation and publication, dependency
reuse, and recoverable package removal.

Publishing an installed application is a separate authorized operation.
User registration and launch go through the Nord User API. A production
package repository and OS update service are not part of this workflow.
See the [application lifecycle](https://github.com/serjykalstryke/NordOS/blob/main/implementations/nordos-independent/tests/write-lifecycle.md) and
[protected dependency reuse](https://github.com/serjykalstryke/NordOS/blob/main/implementations/nordos-independent/tests/dependency-reuse.md) tests.

## Development

    ./thor --version
    ./thor inspect application.npkg
    python3 -m unittest discover -s tests -v

## Specification

https://github.com/serjykalstryke/NordOS/blob/main/docs/architecture/THOR.md

## Publisher authentication

Thor supports detached Ed25519 signatures over a
domain-separated SHA-256 digest of the complete .npkg archive.

    ./thor verify application.npkg \
        --signature application.npkg.sig \
        --public-key publisher.pem \
        --publisher publisher-identity

Verification currently requires an explicitly supplied
publisher identity and trusted public key.

Authenticated packages are not automatically authorized
for installation.

OpenSSL is required for cryptographic verification.

## Dependency planning

Thor supports deterministic exact-version dependency resolution.

- Installed compatible dependencies are reused.
- Different dependency versions may coexist.
- Shared package identities are deduplicated.
- Missing dependencies and circular dependencies are rejected.
- Candidate artifacts require publisher authentication.
- Dependencies are ordered before dependent packages.

Dependency plans are read-only previews and do not authorize
installation or modify the package inventory.

## Transaction staging

Thor prepares isolated installation transactions containing
authenticated artifacts, dependency plans and transaction receipts.

Staging never activates software or modifies installed package records.

Each transaction is published only after its preparation succeeds.
Incomplete preparation directories are removed after handled failures.

The staging root must be an existing private directory belonging
to the caller. Installation authority, protected publisher trust
and transaction recovery remain separate development milestones.

## System publisher trust

Thor can evaluate authenticated artifacts against a protected
publisher policy with explicit key fingerprints, package
identities and application identities.

The system policy location is:

    /ApplicationSpace/NordOS/System/Resources/Thor/publisher-trust.json

The policy and its containing filesystem hierarchy must be
protected from unprivileged modification.

The verify and stage commands accept --system-trust.

Development staging without system trust remains available
but does not authorize installation.

The administrative installer revalidates trust and transactions
before activation, including packages reused from the system store.

## Transaction review

Thor independently revalidates staged package signatures,
publisher policy, artifact identities and dependency plans.

An approval digest binds a decision to the reviewed receipt.
Digest matching does not independently grant installation authority.

Trusted review of reused packages requires recorded publisher
provenance. Older inventory entries without that provenance
are ineligible for trusted reuse.

Review performs no installation or inventory mutation.

## Installed package provenance

Inventory schema version 2 preserves publisher key fingerprints.

Legacy inventory records can be migrated without fabricating
missing provenance. Transactions requiring such records remain
ineligible for trusted reuse.

Transaction review checks recorded publisher provenance against
current publisher policy. Installed payload integrity must still
be independently verified before privileged activation.

## Package preparation

Thor can materialize reviewed package transactions into a
private development package store.

Retained archives are reauthenticated before extraction.
Package directories are addressed by artifact SHA-256.
Executable files receive mode 0555 and passive files 0444.

Preparation neither activates software nor modifies the
installed package inventory.

Privileged installation requires independently established
approval authority, protected storage, installed dependency
integrity verification and transaction recovery.

## Development package installation

Thor can commit approved transactions into an isolated,
unprivileged development package store.

Packages are stored by artifact SHA-256. The SQLite inventory
transaction determines which package objects are installed.

Previously installed payloads are compared against their
authenticated archives before reuse.

An interrupted commit may leave an unindexed package object.
Subsequent transactions must verify such objects before reuse.

This development interface does not authenticate the approver
or activate applications in the live operating system.

## NordOS application publication

Thor integrates with the existing Nord User API application
publication infrastructure.

Committed native packages are reverified before publication.
Bundle identities must match authenticated package manifests.

The initial integration supports standalone x86_64 applications
with exactly one registered application identity.

Development publication remains isolated and unprivileged.
User Space provisioning remains the responsibility of Nord User API.

## Building native packages

Construct an archive from a declarative manifest and a
prepared payload directory:

    ./thor build manifest.json payload/ \
        --output application.npkg

Sign the archive with an Ed25519 publisher key:

    ./thor sign application.npkg \
        --private-key publisher-private.pem

The builder normalizes archive metadata for reproducible
package construction. Existing artifacts are not overwritten.

Publisher private keys remain outside the distributable
package and must never be committed to source control.

Package construction and signing do not authorize installation.

## Administrative installation

The NordOS administrative installer requires root, a protected
package inbox and a system-owned publisher trust policy. The
default approval path requires an interactive console.

In an isolated development session Heimdall can supply a trusted
desktop UID and a private compositor connection through
`--protected-session UID FD`. Thor checks the account against
`nord-admin`, binds each reply to its operation, nonce and review
digest, and invokes the native PAM helper on a fresh credential
stream. Failed or interrupted requests have no console fallback.

Install commits a verified package to the system store. Publish
requires a separate approval to register its application. Declining
the second prompt can leave a committed, unpublished package.
The legacy `--graphical-consent` option still requires the console.

It reuses the native transaction engine and the existing
NordOS administrative publication infrastructure.

Package installation and application publication require
explicit approval. User Space provisioning remains a
separate unprivileged User API operation.

This interface must not be exposed through unrestricted sudo
rules or directly to unprivileged applications.
