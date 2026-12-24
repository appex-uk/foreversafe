// Plain-language messages for the module's stable error codes (docs/wasm-api.md).

import { ApiError } from "/api.js";
import { HistoryError } from "/vaults.js";
import { StoreError } from "/store.js";

const TEXT = {
  wrong_passphrase: "That passphrase does not open this key file. Check it and try again.",
  wrong_owner: "This key file does not belong to this vault.",
  bad_file: "That is not a vault or key file this app can read.",
  verification_failed: "This vault failed verification. It may have been changed or damaged, so it was not opened.",
  insufficient_shares: "Not enough recovery shares to open the vault: more share files are needed.",
  recovery_failed: "The shares did not recover the vault. At least one may be wrong or from another vault.",
  no_recovery: "This vault has no recovery contacts. It can only be opened with its owner key file and passphrase.",
  not_a_contact: "This key file does not hold a share of that vault.",
  request_mismatch: "That recovery request is for a different vault or share set.",
  bad_recovery_file: "That is not a recovery request or share file this app can read.",
  item_exists: "An item with that name already exists.",
  item_not_found: "There is no item with that name.",
  ambiguous_item: "That name exists in more than one compartment. Select a compartment.",
  compartment_not_found: "That compartment no longer exists.",
  compartment_exists: "A compartment with that name already exists.",
  invalid_item: "That item cannot be stored.",
  too_large: "That is too large to store.",
  module_unavailable: "The cryptography module is not running. Reload the page.",
  closed: "The cryptography module was shut down. Reload the page.",
};

/** A message safe to show a person for any error the app can produce. */
export function describeError(err) {
  if (err instanceof HistoryError) return err.message;
  if (err instanceof StoreError) return `Browser storage problem: ${err.message}`;
  if (err instanceof ApiError) {
    // invalid_input messages already explain what to fix, in the module's own words.
    if (err.code === "invalid_input") return err.message.replace(/^app: invalid input: /, "");
    if (err.code === "invalid_item") return err.message.replace(/^vault: invalid item: /, "");
    return TEXT[err.code] ?? err.message;
  }
  return String(err?.message ?? err);
}
