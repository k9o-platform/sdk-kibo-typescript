/**
 * Plain http off loopback for the addresses of your own KMS or Vault: https for any host that is not loopback, with NO
 * opt-in. `K9O_ALLOW_INSECURE_HTTP` and every client option leave this rule as it is: the Vault token and the key
 * operations would travel unencrypted, and an air-gapped Vault needs TLS, or a loopback or sidecar address.
 *
 * The addresses are the Vault address the JWT login goes to (`federation.vaultAddr`), the Vault address the Transit
 * calls go to (`providerConfig.vaultAddress`), and an Azure key URL (`keyRef`, each
 * `expectedKeyRefs` entry). AWS and GCP endpoints are fixed https in the core and are not configurable.
 *
 * The requests themselves are made by the compiled core (`kibo-kms-rest-ffi`), not by this package, so this is a check on
 * configuration only: it runs before the core is loaded and before any token is fetched.
 */

import { KError } from "@k9o/core/errors";
import { classifyBaseUrlTransport, INSECURE_HTTP_CODE } from "@k9o/core/insecure-http";

/** The fixed hint on a refused KMS or Vault address. It carries no part of the address, and it names no opt-in: there is none. */
export const KMS_ADDRESS_HINT =
  "Use an https:// address for your KMS or Vault. Plain http is allowed only to a loopback host (localhost, 127.0.0.1, [::1], *.localhost), such as a sidecar; K9O_ALLOW_INSECURE_HTTP does not apply here.";

/**
 * Refuse `address` when it is plain `http:` to a host that is not loopback, whatever the opt-in says. Throws
 * `K9O_INVALID_BASE_URL` with {@link KMS_ADDRESS_HINT}; the message and context carry only the host and the field. An
 * address that is not an http(s) URL is left to the core, which refuses it.
 */
export function assertKmsAddressSecure(address: string | null | undefined, field: string): void {
  if (typeof address !== "string") return;
  let u: URL;
  try {
    u = new URL(address);
  } catch {
    // Not a URL: the Rust core refuses a non-https Vault or Azure address itself.
    return;
  }
  if (u.protocol !== "http:") return;
  if (classifyBaseUrlTransport(address, false) !== "refused") return;
  throw new KError({
    code: INSECURE_HTTP_CODE,
    message: `Plain http to ${u.host} is refused: it is not a loopback host, and your KMS or Vault is reached only over https.`,
    context: { host: u.host, field },
    recommendation: KMS_ADDRESS_HINT,
    status: null,
  });
}
