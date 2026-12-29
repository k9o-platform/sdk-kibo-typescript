/**
 * AES-256-GCM-SIV (RFC 8452) from the bound core, for callers that hold their own item keys, such as the audit change
 * journal opener in `@k9o/core` (`openAuditChanges({ aeadSivOpen })`). ZERO crypto here: the function is the core's
 * `aead_siv_open`, passed through. This layer checks that the core has the export and keeps the key and the core's own
 * error text out of anything it throws.
 */

import { KError } from "@k9o/core/errors";
import { loadBundledWasm, type ZkWasm } from "./crypto.ts";
import { loadZkGlue, nodeDeps } from "./wasm-loader.ts";

/** Same signature as the core's `aead_siv_open`: a 32-byte key, a 12-byte nonce, the AAD as given, and `ciphertext || tag`. */
export type AeadSivOpen = (key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ciphertext: Uint8Array) => Uint8Array;

/** The first Kibo core build that exports `aead_siv_open` and `aead_siv_seal`. */
export const KIBO_AEAD_SIV_MIN_CORE = "2.16.7";

/** The fixed text thrown when the core refuses to open; never the core's own message, which may name inputs. */
const OPEN_FAILED = "aead_siv: open failed";

/** Wrap the core's `aead_siv_open`. An older core (no export) fails with `KIBO_CORE_TOO_OLD`, never a fallback. */
export function aeadSivOpenFrom(wasm: ZkWasm): AeadSivOpen {
  const open = wasm.aead_siv_open;
  if (typeof open !== "function") {
    throw new KError({
      code: "KIBO_CORE_TOO_OLD",
      message: `the Kibo core loaded here has no aead_siv_open; it needs zk-bundle-v${KIBO_AEAD_SIV_MIN_CORE} or later`,
      context: {},
      recommendation: `Install a @k9o/kibo release that bundles zk-bundle-v${KIBO_AEAD_SIV_MIN_CORE} or later.`,
    });
  }
  return (key, nonce, aad, ciphertext) => {
    try {
      return open.call(wasm, key, nonce, aad, ciphertext);
    } catch {
      throw new Error(OPEN_FAILED);
    }
  };
}

/** Load the bundled core and return its `aead_siv_open`. */
export async function loadAeadSivOpen(): Promise<AeadSivOpen> {
  return aeadSivOpenFrom(await loadBundledWasm());
}

/**
 * Load the core vendored in another install of this package (`<packageDir>/wasm/`) and return its `aead_siv_open`.
 * For a host that bundles this package's code (the `k9o` CLI) and so cannot find its own `wasm/` directory: it names the
 * installed copy and decides for itself which versions it accepts.
 */
export async function loadAeadSivOpenFromPackage(packageDir: string): Promise<AeadSivOpen> {
  const dir = packageDir.split("\\").join("/").replace(/\/+$/, "");
  const url = `file://${dir.startsWith("/") ? "" : "/"}${dir.split("/").map(encodeURIComponent).join("/")}/src/index.ts`;
  return aeadSivOpenFrom(await loadZkGlue(nodeDeps(url)));
}
