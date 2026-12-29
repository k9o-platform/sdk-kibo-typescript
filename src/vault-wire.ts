/**
 * The converter between the vault client's camelCase types and the gateway's snake_case JSON.
 *
 * Every shape lists, field by field, the keys of one object. Metadata keys are the tenant's own and enum values are
 * never touched. A listed field's wire name is its snake_case spelling (`createdAt` is `created_at`).
 *
 *  - Requests ({@link toWire}): a key that is not listed is refused before anything is sent.
 *  - Responses ({@link fromWire}): a key that is not listed is handed on as it arrived.
 */

import { KError } from "@k9o/core/errors";
import type { Envelope } from "@k9o/core/envelope";

export type Shape =
  | { readonly kind: "object"; readonly fields: ReadonlyMap<string, Shape | null> }
  | { readonly kind: "list"; readonly item: Shape };

const snake = (name: string): string => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();

/** An object: `scalars` are copied untouched, `nested` have a shape of their own. */
function obj(scalars: string, nested: Readonly<Record<string, Shape>> = {}): Shape {
  const fields = new Map<string, Shape | null>();
  for (const name of scalars.split(/\s+/)) if (name !== "") fields.set(name, null);
  for (const [name, shape] of Object.entries(nested)) fields.set(name, shape);
  return { kind: "object", fields };
}

const list = (item: Shape): Shape => ({ kind: "list", item });

function walk(shape: Shape, value: unknown, at: string, outbound: boolean): unknown {
  if (shape.kind === "list") return Array.isArray(value) ? value.map((v, i) => walk(shape.item, v, `${at}[${i}]`, outbound)) : value;
  if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
  const from = new Map<string, readonly [string, Shape | null]>();
  for (const [name, nested] of shape.fields) from.set(outbound ? name : snake(name), [outbound ? snake(name) : name, nested]);
  const out: Array<[string, unknown]> = [];
  for (const [key, v] of Object.entries(value)) {
    // A key set to `undefined` carries nothing (JSON would not send it).
    if (v === undefined) continue;
    const field = from.get(key);
    if (field === undefined) {
      if (outbound) {
        throw new KError({
          code: "K9O_INVALID_FIELD_VALUE",
          message: `${at}.${key} is not a field of this request`,
          context: { field: `${at}.${key}`, reason: "unknown_key" },
          recommendation: "Use the camelCase names of the SDK's types.",
        });
      }
      out.push([key, v]);
      continue;
    }
    const [name, nested] = field;
    out.push([name, nested === null ? v : walk(nested, v, `${at}.${key}`, outbound)]);
  }
  return Object.fromEntries(out);
}

/** A caller's value, as the gateway takes it. Unlisted keys are refused. */
export function toWire(shape: Shape, value: unknown, at = "input"): Record<string, unknown> {
  return walk(shape, value, at, true) as Record<string, unknown>;
}

/** A gateway answer, as the SDK's types name it. */
export function fromWire<T>(shape: Shape, value: unknown): T {
  return walk(shape, value, "data", false) as T;
}

/** Convert the `data` of an enveloped answer. */
export async function answer<T>(shape: Shape, call: Promise<Envelope<unknown>>): Promise<Envelope<T>> {
  const env = await call;
  return { ...env, data: fromWire<T>(shape, env.data) };
}

const VISIBILITY = obj("kind principals roles");

// Requests.
export const STORE_DEK_BODY = obj("envelope provider keyVersionRef");
export const CREATE_SECRET_BODY = obj("value metadata", { visibility: VISIBILITY });
export const UPDATE_SECRET_BODY = obj("value metadata");
export const MOVE_SECRET_BODY = obj("newPath");
export const REVEAL_CHALLENGE_BODY = obj("reason");

// Answers.
const SUMMARY = obj("id name ownerId version kid createdAt createdBy updatedAt updatedBy rotatedAt retiredAt metadata", { visibility: VISIBILITY });
export const SECRET_SUMMARY = SUMMARY;
export const SECRET_LIST = obj("nextCursor", { secrets: list(SUMMARY) });
export const REVEAL_CHALLENGE = obj("challenge expiresAt");
export const REVEALED_SECRET = obj("id name version value revealedAt", { attestationTier: obj("urn operator verified") });
export const UPDATED_SECRET = obj("id name version");
export const ROTATED_SECRET = obj("id name version rotatedAt ledgerSequenceNumber");
export const MOVED_SECRET = obj("id name event");
export const RETIRED_SECRET = obj("id retiredAt");
export const DEK_HANDLE = obj("id createdAt");
export const DEK_RECORD = obj("id envelope provider keyVersionRef createdAt");
