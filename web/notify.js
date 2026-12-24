// Toasts, with their position decided in one place. Bottom-left keeps them off
// the bottom-right, where every card's primary button sits, and off the navbar
// controls at the top right: a toast must never cover the thing the user is
// about to click.

import { toast } from "/wds/wds.js";

const POSITION = "bottom-left";
const wrap = (kind) => (title, options = {}) => toast[kind](title, { position: POSITION, ...options });

export const notify = { success: wrap("success"), error: wrap("error"), warning: wrap("warning"), info: wrap("info") };
