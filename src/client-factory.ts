/**
 * `createKiboClient(config)` — per-instance Kibo (ZK vault) SDK factory.
 *
 * Composes into `@k9o/core` as `client.kibo` (re-export, available when a
 * project is bound — the same composition pattern as `@k9o/gate`). Reuses the
 * core HTTP layer (`@k9o/core/http`) so the bearer/header/retry contract is
 * identical to the rest of the SDK pool.
 */

import { type HttpClientConfig } from "@k9o/core/http";
import { assertSecureBaseUrl } from "@k9o/core/url-grammar";
import { makeVaultNamespace } from "./vault.ts";

/** Shape of the per-instance client returned by `createKiboClient`. */
export type KiboClient = {
  /** Vault surface: `vault.secrets.*` and `vault.zkDeks.{store,fetch}`. */
  vault: ReturnType<typeof makeVaultNamespace>;
};

/**
 * Construct a Kibo client bound to the supplied (core) HTTP config. A plain `http://` base URL to a host that is not
 * loopback is refused here (`K9O_INVALID_BASE_URL`) unless `config.allowInsecureHttp` or `K9O_ALLOW_INSECURE_HTTP`
 * opts in, the same rule `createClient` applies.
 */
export function createKiboClient(config: HttpClientConfig): KiboClient {
  assertSecureBaseUrl(config.baseUrl, { allowInsecureHttp: config.allowInsecureHttp });
  return {
    vault: makeVaultNamespace(config),
  };
}
