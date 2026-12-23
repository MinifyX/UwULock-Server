import { NyuBusy, NyuScene, useDelayedVisible, type NyuSceneName } from '@uwusuite/design';
import type { ReactNode } from 'react';
import { t } from '../lib/i18n';

/**
 * Waiting for the vault, the server or the admin portal: Nyu waits with the text below. Appears
 * only after a moment (`useDelayedVisible`), so a quick load shows nothing at all. Nyu is
 * decoration; the text is the status screen readers hear.
 */
export function NyuLoading({ text }: { text?: string }) {
  const visible = useDelayedVisible(true);
  return <div className="nyu-loading">{visible && <NyuBusy label={text ?? t('Lädt …')} />}</div>;
}

/**
 * "Nothing here yet" in a list of a settings page or the admin portal: the text with a small,
 * sleepy Nyu in front. The text stays a paragraph of its own for screen readers.
 */
export function EmptyNote({
  children,
  mood = 'sleepy',
}: {
  children: ReactNode;
  mood?: NyuSceneName;
}) {
  return (
    <div className="empty-note nyu-note">
      <NyuScene name={mood} size={40} />
      <p>{children}</p>
    </div>
  );
}
