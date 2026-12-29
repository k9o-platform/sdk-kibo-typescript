/**
 * The one place the camelCase TypeScript input becomes the object the Kibo core reads. The core (Rust serde) names its
 * fields in snake_case and ignores a field it does not know, so every level here is written out field by field, and a
 * field that is not listed is refused: a misspelt `posturePolicy` or `encryptionContext` must never be dropped quietly.
 *
 * Rules: a field you leave out is left out of the core's object (`null` stays `null`); enum values, bytes and the `key`
 * and `value` of an encryption-context pair are passed through as given. No error carries a value, only a field name.
 */

import { KError } from "@k9o/core/errors";
import type {
  KiboAllowedOracleModes,
  KiboCredential,
  KiboDecryptInput,
  KiboEncryptInput,
  KiboKeyRef,
  KiboKvPair,
  KiboPosturePolicy,
  KiboProviderConfig,
} from "./crypto-types.ts";

type Wire = Record<string, unknown>;
/** Every field of `T`, so that a field added to the type without a line here does not compile. */
type Fields<T> = Record<keyof T, true>;
/** A spelling this package does not take (the core's own, or a former name) to the field to write instead. */
type Retired = Record<string, string>;

export function refuseField(message: string, field: string): KError {
  return new KError({ code: "K9O_INVALID_FIELD_VALUE", message, context: { field }, recommendation: null });
}

/** `value` as an object holding only the listed fields. */
export function onlyFields<T>(value: unknown, path: string, allowed: Fields<T>, retired: Retired = {}): T {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw refuseField(`${path} must be an object`, path);
  }
  for (const old of Object.keys(retired)) {
    if (old in value) throw refuseField(`${path}.${old} is not a field: write ${retired[old]}`, `${path}.${old}`);
  }
  for (const name in value) {
    if (!Object.prototype.hasOwnProperty.call(allowed, name)) {
      throw refuseField(`${path}.${name} is not a field`, `${path}.${name}`);
    }
  }
  return value as T;
}

function put(out: Wire, name: string, value: unknown): void {
  if (value !== undefined) out[name] = value;
}

function nested(value: unknown, convert: (v: unknown) => unknown): unknown {
  return value === undefined || value === null ? value : convert(value);
}

function list(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) throw refuseField(`${path} must be an array`, path);
  return value;
}

/** Only that there is one: its format is the core's rule, and `decrypt` takes any id (a wrong one does not open). */
function projectId(value: unknown, path: string): string {
  if (typeof value !== "string" || value === "") {
    throw refuseField(`${path} is required: a non-empty string, the id of the project this client uses`, path);
  }
  return value;
}

function credential(value: unknown, path: string): Wire {
  const v = onlyFields<KiboCredential>(value, path, { secret: true, expiresAtUnixSecs: true }, { expires_at_unix_secs: "expiresAtUnixSecs" });
  const out: Wire = {};
  put(out, "secret", v.secret);
  put(out, "expires_at_unix_secs", v.expiresAtUnixSecs);
  return out;
}

export function toWasmKeyRef(value: unknown, path: string): { version?: number; external_ref?: string } {
  const v = onlyFields<KiboKeyRef>(value, path, { version: true, externalRef: true }, { external_ref: "externalRef" });
  const out: Wire = {};
  put(out, "version", v.version);
  put(out, "external_ref", v.externalRef);
  return out;
}

export function toWasmProviderConfig(value: unknown, path: string): { aws_region?: string; vault_address?: string; vault_redirect_allow_origins?: string[] } {
  const v = onlyFields<KiboProviderConfig>(value, path, { awsRegion: true, vaultAddress: true, vaultRedirectAllowOrigins: true }, { aws_region: "awsRegion", vault_address: "vaultAddress", vault_redirect_allow_origins: "vaultRedirectAllowOrigins" });
  const out: Wire = {};
  put(out, "aws_region", v.awsRegion);
  put(out, "vault_address", v.vaultAddress);
  put(out, "vault_redirect_allow_origins", v.vaultRedirectAllowOrigins);
  return out;
}

function encryptionContext(value: unknown, path: string): Wire[] {
  return list(value, path).map((pair, i) => {
    const v = onlyFields<KiboKvPair>(pair, `${path}[${i}]`, { key: true, value: true });
    const out: Wire = {};
    put(out, "key", v.key);
    put(out, "value", v.value);
    return out;
  });
}

function allowedOracleModes(value: unknown, path: string): Wire {
  const v = onlyFields<KiboAllowedOracleModes>(value, path, { brokered: true, direct: true });
  const out: Wire = {};
  put(out, "brokered", v.brokered);
  put(out, "direct", v.direct);
  return out;
}

function posturePolicy(value: unknown, path: string): Wire {
  const v = onlyFields<KiboPosturePolicy>(
    value,
    path,
    { minCustodyPosture: true, allowedOracleModes: true },
    { min_custody_posture: "minCustodyPosture", allowed_oracle_modes: "allowedOracleModes" },
  );
  const out: Wire = {};
  put(out, "min_custody_posture", v.minCustodyPosture);
  put(out, "allowed_oracle_modes", nested(v.allowedOracleModes, (m) => allowedOracleModes(m, `${path}.allowedOracleModes`)));
  return out;
}

/** What `zk_encrypt` and `zk_decrypt` are handed. Only the fields this package checks before the call are typed. */
export type WasmInput = Wire & {
  provider_config?: { vault_address?: string } | null;
  key_ref?: { external_ref?: string } | null;
  expected_key_refs?: string[];
};

export function toWasmEncryptInput(input: KiboEncryptInput): WasmInput {
  const v = onlyFields<KiboEncryptInput>(
    input,
    "input",
    {
      provider: true,
      posture: true,
      strategy: true,
      oracleMode: true,
      kmsCredential: true,
      keyRef: true,
      providerConfig: true,
      projectId: true,
      attestationTier: true,
      encryptionContext: true,
      plaintext: true,
      posturePolicy: true,
      expectedKeyRefs: true,
    },
    {
      oracle_mode: "oracleMode",
      kmsCred: "kmsCredential",
      kms_cred: "kmsCredential",
      kms_credential: "kmsCredential",
      key_ref: "keyRef",
      provider_config: "providerConfig",
      project_id: "projectId",
      attestation_tier: "attestationTier",
      encryption_context: "encryptionContext",
      posture_policy: "posturePolicy",
      expected_key_refs: "expectedKeyRefs",
    },
  );
  const out: Wire = {};
  put(out, "provider", v.provider);
  put(out, "posture", v.posture);
  put(out, "strategy", v.strategy);
  put(out, "oracle_mode", v.oracleMode);
  put(out, "kms_credential", nested(v.kmsCredential, (c) => credential(c, "input.kmsCredential")));
  put(out, "key_ref", nested(v.keyRef, (k) => toWasmKeyRef(k, "input.keyRef")));
  put(out, "provider_config", nested(v.providerConfig, (p) => toWasmProviderConfig(p, "input.providerConfig")));
  put(out, "project_id", projectId(v.projectId, "input.projectId"));
  put(out, "attestation_tier", v.attestationTier);
  put(out, "encryption_context", nested(v.encryptionContext, (c) => encryptionContext(c, "input.encryptionContext")));
  put(out, "plaintext", v.plaintext);
  put(out, "posture_policy", nested(v.posturePolicy, (p) => posturePolicy(p, "input.posturePolicy")));
  put(out, "expected_key_refs", nested(v.expectedKeyRefs, (r) => [...list(r, "input.expectedKeyRefs")]));
  return out as WasmInput;
}

export function toWasmDecryptInput(input: KiboDecryptInput): WasmInput {
  const v = onlyFields<KiboDecryptInput>(
    input,
    "input",
    {
      kmsCredential: true,
      providerConfig: true,
      projectId: true,
      envelope: true,
      strategy: true,
      attestationTier: true,
      encryptionContext: true,
      expectedKeyRefs: true,
    },
    {
      kmsCred: "kmsCredential",
      kms_cred: "kmsCredential",
      kms_credential: "kmsCredential",
      provider_config: "providerConfig",
      project_id: "projectId",
      attestation_tier: "attestationTier",
      encryption_context: "encryptionContext",
      expected_key_refs: "expectedKeyRefs",
    },
  );
  const out: Wire = {};
  put(out, "kms_credential", nested(v.kmsCredential, (c) => credential(c, "input.kmsCredential")));
  put(out, "provider_config", nested(v.providerConfig, (p) => toWasmProviderConfig(p, "input.providerConfig")));
  put(out, "project_id", projectId(v.projectId, "input.projectId"));
  put(out, "envelope", v.envelope);
  put(out, "strategy", v.strategy);
  put(out, "attestation_tier", v.attestationTier);
  put(out, "encryption_context", nested(v.encryptionContext, (c) => encryptionContext(c, "input.encryptionContext")));
  put(out, "expected_key_refs", nested(v.expectedKeyRefs, (r) => [...list(r, "input.expectedKeyRefs")]));
  return out as WasmInput;
}
