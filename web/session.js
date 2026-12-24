// The one unlocked vault of this page, and auto-lock. The secrets themselves live
// in the Wasm worker behind the numeric `session` handle; this only remembers
// which vault is open and what the screens show about it.

let current = null;
let pending = null; // vault bytes from a change that could not be saved: { bytes, reason }

/** { id, name, session, policy, contacts, items } for the open vault, or null. */
export const currentSession = () => current;

export function setSession(s) { current = s; }

/** A change that is applied in the worker but not yet stored: { bytes, reason } or null. */
export const pendingSave = () => pending;
export function setPendingSave(p) { pending = p; }

/** Locks the open vault: the worker discards its secrets. Resolves with whether anything was open. */
export async function lockCurrent(client) {
  const open = current;
  current = null;
  pending = null;
  if (!open) return false;
  try {
    await client.call(open.scoped ? "lockScoped" : "lock", { session: open.session });
  } catch { /* the worker is gone, which also discards them */ }
  return true;
}

/**
 * Calls onLock after ms without a pointer press, key press or return to the tab.
 * Returns stop(). A long unlock is only as safe as the device is unattended.
 */
export function startAutoLock({ ms, onLock }) {
  let timer = null;
  const arm = () => { clearTimeout(timer); timer = setTimeout(onLock, ms); };
  const events = ["pointerdown", "keydown", "visibilitychange"];
  for (const e of events) addEventListener(e, arm, true);
  arm();
  return () => { clearTimeout(timer); for (const e of events) removeEventListener(e, arm, true); };
}
