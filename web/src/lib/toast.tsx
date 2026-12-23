/**
 * Short notes at the bottom of the window: "Copied", "Synced". @uwusuite/design's toasts
 * (`<Toaster store={toasts} />` in App and AdminApp), with the package's rules: errors stay until
 * closed, the same note again counts up. Quicker than the package's default for info, because
 * most of them answer a click that was just made.
 */

import { createToasts } from '@uwusuite/design';

export const toasts = createToasts({ infoMs: 2600 });

export function toast(text: string, tone: 'info' | 'error' = 'info') {
  toasts.show(text, { tone });
}
