# Changelog

## 1.6.0

### Upgrading from 1.5

- The platform's address is now `api.k9o.dev`. The old address, `api.k9o.io`, has been switched off, so earlier versions cannot connect on their default address: upgrade, or set the base URL to `https://api.k9o.dev` (your organization's own address is `https://<org>.api.k9o.dev`). Change any `k9o.io` address in your configuration, network allow-lists and content security policies too.
- Binds Kibo core 2.18.1. A KMS or Vault redirect is refused with `K9O_REDIRECT_REFUSED`. New optional `providerConfig.vaultRedirectAllowOrigins` (Vault only, unset by default) lists the node origins a redirect may be followed to.
- Upgrade the gateway first or together: the wire JSON is snake_case, this release needs a gateway of the same generation, and the gateway refuses the old camelCase spellings (400 `K9O_RETIRED_WIRE_KEY`).
- Anything of yours that reads the step-up challenge reads `scope_set_root`, `min_tier`, `max_age_sec`, `single_use` and `rp_id`.
- `encrypt`, `decrypt` and `createKiboClientCore` take camelCase fields, and `encrypt` and `decrypt` need `projectId`.

### Breaking (project id)

- `encrypt` and `decrypt` input has a new required field, `projectId`: the id of the project the client uses. It is bound into the envelope, so an envelope sealed for one project does not open for another. A missing or empty one throws `K9O_INVALID_FIELD_VALUE` before the core is called.
- Envelopes made by `encrypt` in earlier versions do not open with this version. Open them with the earlier version and seal them again. Ciphertexts of `createKiboClientCore` still open.
- The credential field is `kmsCredential`. `kmsCred` and `kms_cred` are refused with the name to write.
- `encrypt` and `decrypt` refuse a Kibo core that does not declare that it binds the project id (`K9O_CRYPTO_PROJECT_BINDING_UNSUPPORTED`), before the core is called. They need `zk-bundle-v2.18.0` or later.
- The core refuses an `encryptionContext` key that starts with `kibo:` with `K9O_INVALID_FIELD_VALUE`.
- `createKiboClientCore` hands `app_crypto_seal` and `app_crypto_open` the credential as `kms_credential`, so it needs the same core. A `wasm` object of your own reads that name.

### Breaking (wire names)

- The step-up challenge is read, and the `x-k9o-step-up-proof` header is sent, with the gateway's snake_case names (`scope_set_root`, `min_tier`, `max_age_sec`, `single_use`, `rp_id`). The SDK's own names do not change; the old spellings are not read.

### Added

- `vault.secrets.reveal` answers the reveal's step-up. Without a proof it throws 401 `K9O_STEP_UP_REQUIRED` (the challenge via `stepUpChallengeOf`, or `context.step_up.unsatisfiable` with reason `secret_id_unresolved`). `stepUp` (a hook) is called once and the same reveal, with the same reveal challenge, is sent once more with `x-k9o-step-up-proof`; `stepUpHandoff` (a person's browser-approved proof, action `vault.reveal`, target the `sec_` id, params from `revealHandoffParams(name)`) is sent once in `x-k9o-step-up-handoff`. The challenge is never re-minted and a proof is never sent twice; both options together are refused before sending.

- `expectedKeyRefs` on `encrypt` and `decrypt` input: the keys you allow. A core that does not declare that it enforces it is refused with `K9O_CRYPTO_KEY_PIN_UNENFORCED`.
- `aeadSivOpenFrom(core)`, `loadAeadSivOpen()` and `loadAeadSivOpenFromPackage(dir)`: the Kibo core's `aead_siv_open` (RFC 8452 AES-256-GCM-SIV) as a function you can pass to `openAuditChanges({ aeadSivOpen })` in `@k9o/core`. The package adds no cryptography. A core without the export (older than `zk-bundle-v2.16.7`) fails with `KIBO_CORE_TOO_OLD`; a refusal to open is the fixed text `aead_siv: open failed`, with no key bytes and none of the core's own message. `ZkWasm` gains the optional `aead_siv_seal` and `aead_siv_open`.

### Changed

- **Breaking:** the fields of `encrypt` and `decrypt` input are camelCase: `kmsCredential` (`secret`, `expiresAtUnixSecs`), `keyRef` (`version`, `externalRef`), `providerConfig` (`awsRegion`, `vaultAddress`), `attestationTier`, `encryptionContext`, `oracleMode`, `posturePolicy` (`minCustodyPosture`, `allowedOracleModes`). Enum values, bytes and the `key` and `value` of a context pair are unchanged.
- **Breaking:** `createKiboClientCore` takes camelCase fields: `providerConfig.awsRegion` and `vaultAddress`; in `federation`, `roleArn`, `sessionName`, `keyArn`, `durationSecs`, `tenantId`, `clientId`, `vaultAddr`, `jwtAuthMount`. An unlisted field in `keyRef`, `providerConfig` or `federation` is refused. The `field` of a refused address is `providerConfig.vaultAddress`, `federation.vaultAddr` or `keyRef`.
- A field that is not listed, at any level of the input, throws `K9O_INVALID_FIELD_VALUE` before the core is called; a former snake_case spelling is refused with the field to write.
- The vault client sends and reads the gateway's snake_case JSON (`new_path`, `key_version_ref`, `next_cursor`, `owner_id`, `attestation_tier` and the rest). Public types are unchanged. An input key a request type does not list is refused before anything is sent (`K9O_INVALID_FIELD_VALUE`, `context.reason` `unknown_key`). Metadata keys are sent as given.
- `createKiboClient` refuses a plain `http://` base URL to a host that is not loopback with `K9O_INVALID_BASE_URL` unless `allowInsecureHttp` on the config or `K9O_ALLOW_INSECURE_HTTP=1` (or `true`) opts in. Vault calls follow redirects under the `@k9o/core` policy, so a reveal challenge or bearer never goes to another origin.
- `createKiboClientCore` refuses a plain `http://` address to a host that is not loopback in `federation.vaultAddr`, `providerConfig.vaultAddress`, or an Azure key URL in `keyRef` or `expectedKeyRefs`, with `K9O_INVALID_BASE_URL` and `context` of `{ host, field }`, before any token is fetched; a per-call `expectedKeyRefs` is checked when the call starts. No opt-in applies to these addresses: `K9O_ALLOW_INSECURE_HTTP` and `allowInsecureHttp` leave the refusal in place. An air-gapped Vault needs TLS, or a loopback or sidecar address. Standalone `encrypt` and `decrypt` check `providerConfig.vaultAddress`, Azure key URLs in `expectedKeyRefs` (and, on `encrypt`, an Azure `keyRef`) the same way before the core is loaded. The fixed hint is exported as `KMS_ADDRESS_HINT`.

### Fixed

- A step-up refusal that no proof can meet (`context.step_up.unsatisfiable`, or reason `session_required`) never calls the reveal's step-up hook.

## 1.5.2

### Changed

- README: Architecture at a glance, illustrations, and the package table lists only the packages for that SDK.

## 1.5.0

### Added

- `createKiboClientCore` matches the configured key against the call's `expectedKeyRefs` before it fetches a federated token or exchanges a credential; a key outside the call's pin gets `K9O_CRYPTO_UNEXPECTED_KEY` on every item, with no token fetch and no seal or open.
- `createKiboClientCore(config)`: the client core for `client.crypto` on a BYOK or HYOK project. Register it with `client.crypto.useClientCore(...)`. It fetches the federated token, exchanges it with your cloud (`acquire_kms_credential`, with a deadline, 30 s by default), then seals or opens with your own KMS. Needs `zk-bundle-v2.15.0` or later.
- A key pin is required: it refuses to be built without a non-empty `expectedKeyRefs`, refuses a core that does not list `expected_key_refs`, and never takes the key, provider or project from the platform's answer. A response naming another provider or project is refused.

### Changed

- README description.
- The Vault federation field is `jwt_auth_mount` (the JWT auth mount, `jwt` for `auth/jwt`), not `mount`.

## 1.3.0 — 2026-10-26

### Changed

- `vault.secrets.get(name)` looks the secret up by exact name through the list route and returns its metadata.
- `region` is optional on every named-secret method.
- `vault.secrets.revealChallenge` takes an optional `reason`.
- `KIBO_WASM_ERROR` now says whether the core is missing or present but failed to load.
- README: `encrypt` and `decrypt` are standalone exports, not methods on the client. The vault is `client.kibo.vault`.

### Removed

- Nothing.

### Added

- Nothing. `setZkWasm(core)` remains the way to supply your own core.

## 1.0.0

First public release.
