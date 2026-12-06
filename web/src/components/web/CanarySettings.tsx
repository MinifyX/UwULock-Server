import { useCallback, useEffect, useState } from 'react';
import { Button, Icon, ICONS, IconButton } from '@uwusuite/design';
import { generatePassword, saveItem, type Draft } from '../../lib/api';
import { errorText } from '../../lib/errors';
import { GENERATOR_DEFAULTS } from '../../lib/generator';
import { when } from '../../lib/format';
import {
  canaries,
  canaryHits,
  createCanary,
  deleteCanary,
  type Canary,
  type CanaryHit,
  type CanaryType,
} from '../../lib/honeypot';
import { t, useLanguage } from '../../lib/i18n';
import { toast } from '../../lib/toast';
import { Modal } from '../Modal';
import { ResultLine, type Result } from './controls';

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    toast(t('Kopiert ✧'));
  } catch (e) {
    toast(errorText(e), 'error');
  }
}

const target = (canary: Canary) => canary.url ?? canary.email ?? '';

/** The vault item that carries the canary: it has to look like any other login. */
async function canaryDraft(canary: Canary, name: string): Promise<Draft> {
  const login =
    canary.type === 'login'
      ? {
          username: canary.email,
          password: (await generatePassword(GENERATOR_DEFAULTS)).password,
          uris: [{ uri: location.origin, match: null }],
        }
      : { username: null, password: null, uris: [{ uri: canary.url ?? '', match: null }] };
  return {
    kind: 'login',
    name,
    notes: null,
    favorite: false,
    reprompt: false,
    folderId: null,
    login,
    fields: [],
  };
}

function hitText(hit: CanaryHit) {
  if (hit.event === 'opened') return t('Link geöffnet');
  if (hit.event === 'submitted')
    return hit.username
      ? t('Formular abgeschickt mit „{username}“', { username: hit.username })
      : t('Formular abgeschickt');
  return t('Anmeldeversuch');
}

/** Canaries: a link or a login address put into the vault as bait. Using it gives a thief away. */
export function CanarySettings() {
  useLanguage();
  const [list, setList] = useState<Canary[] | null>(null);
  const [limit, setLimit] = useState(0);
  const [result, setResult] = useState<Result>(null);
  const [busy, setBusy] = useState(false);
  const [creating, setCreating] = useState<CanaryType | null>(null);
  const [name, setName] = useState('');
  const [deleting, setDeleting] = useState<Canary | null>(null);
  const [showing, setShowing] = useState<Canary | null>(null);

  const reload = useCallback(() => {
    canaries().then(
      (page) => {
        setList(page.data);
        setLimit(page.limit);
      },
      (e) => setResult({ tone: 'error', text: errorText(e) }),
    );
  }, []);
  useEffect(reload, [reload]);

  const open = (type: CanaryType) => {
    setName(type === 'link' ? t('Notfall-Zugang Bank') : t('Alter Mail-Zugang'));
    setCreating(type);
  };

  const create = async (type: CanaryType) => {
    setBusy(true);
    setResult(null);
    try {
      const canary = await createCanary(type);
      setCreating(null);
      reload();
      try {
        await saveItem(null, await canaryDraft(canary, name.trim() || t('Login')));
        setResult({
          tone: 'info',
          text: t('Angelegt und als „{name}“ in deinem Tresor abgelegt.', { name: name.trim() }),
        });
      } catch (e) {
        setResult({
          tone: 'error',
          text: t('Angelegt, aber nicht im Tresor abgelegt: {error}', { error: errorText(e) }),
        });
      }
    } catch (e) {
      setResult({ tone: 'error', text: errorText(e) });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (canary: Canary) => {
    setDeleting(null);
    try {
      await deleteCanary(canary.id);
      setResult({
        tone: 'info',
        text: t('Gelöscht. Den Eintrag im Tresor kannst du jetzt auch löschen.'),
      });
      reload();
    } catch (e) {
      setResult({ tone: 'error', text: errorText(e) });
    }
  };

  const full = list !== null && list.length >= limit;

  return (
    <>
      <h3 className="settings-heading">{t('Kanarienvögel')}</h3>
      <p className="settings-lead">
        {t(
          'Ein Kanarienvogel ist ein Köder in deinem Tresor: ein Link oder eine Anmeldeadresse, die nur dort steht. Benutzt ihn jemand, hat jemand deinen Tresor gelesen, und du bekommst sofort einen Hinweis.',
        )}
      </p>
      <ResultLine result={result} />
      <div className="button-row">
        <Button variant="primary" disabled={busy || full} onClick={() => open('link')}>
          {t('Link anlegen')}
        </Button>
        <Button disabled={busy || full} onClick={() => open('login')}>
          {t('Anmeldeadresse anlegen')}
        </Button>
      </div>
      {list !== null && (
        <p className="settings-lead">{t('{n} von {limit} angelegt.', { n: list.length, limit })}</p>
      )}
      <ul className="device-list">
        {list?.map((canary) => (
          <li key={canary.id} className="device">
            <Icon icon={canary.type === 'link' ? ICONS.website : ICONS.account} size="lg" />
            <span className="device-text">
              <b className="mono">{target(canary)}</b>
              <small>
                {[
                  t('angelegt {date}', { date: when(canary.created) ?? '' }),
                  canary.hits === 1 ? t('1 Treffer') : t('{n} Treffer', { n: canary.hits }),
                  canary.lastHit ? t('zuletzt {date}', { date: when(canary.lastHit) ?? '' }) : null,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </small>
            </span>
            <IconButton
              icon={ICONS.copy}
              label={t('{label} kopieren', { label: target(canary) })}
              onClick={() => void copy(target(canary))}
            />
            <IconButton
              icon={ICONS.history}
              label={t('Treffer zeigen')}
              onClick={() => setShowing(canary)}
            />
            <IconButton
              icon={ICONS.delete}
              label={t('{label} löschen', { label: target(canary) })}
              onClick={() => setDeleting(canary)}
            />
          </li>
        ))}
        {list?.length === 0 && <li className="empty-note">{t('Noch keine Kanarienvögel.')}</li>}
      </ul>
      {creating && (
        <Modal
          title={creating === 'link' ? t('Link anlegen') : t('Anmeldeadresse anlegen')}
          onCancel={() => setCreating(null)}
          footer={
            <>
              <span className="spacer" />
              <Button data-secondary onClick={() => setCreating(null)}>
                {t('Abbrechen')}
              </Button>
              <Button variant="primary" disabled={busy} onClick={() => void create(creating)}>
                {t('Anlegen')}
              </Button>
            </>
          }
        >
          <p className="dialog-lead">
            {creating === 'link'
              ? t(
                  'Der Link kommt als Login in deinen Tresor. Gib ihm einen Namen, der nach etwas Wertvollem klingt, aber nicht nach Köder.',
                )
              : t(
                  'Die Adresse kommt mit einem zufälligen Passwort als Login für diesen Server in deinen Tresor. Wer sich damit anmelden will, verrät sich.',
                )}
          </p>
          <label className="field">
            <span>{t('Name im Tresor')}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} maxLength={100} />
          </label>
        </Modal>
      )}
      {deleting && (
        <Modal
          title={t('Kanarienvogel löschen?')}
          tone="warning"
          onCancel={() => setDeleting(null)}
          footer={
            <>
              <span className="spacer" />
              <Button data-secondary onClick={() => setDeleting(null)}>
                {t('Abbrechen')}
              </Button>
              <Button variant="danger" onClick={() => void remove(deleting)}>
                {t('Löschen')}
              </Button>
            </>
          }
        >
          <p className="dialog-lead">
            {t(
              '{target} schlägt danach nicht mehr an. Der Eintrag in deinem Tresor bleibt, bis du ihn selbst löschst.',
              { target: target(deleting) },
            )}
          </p>
        </Modal>
      )}
      {showing && <CanaryHits canary={showing} onClose={() => setShowing(null)} />}
    </>
  );
}

function CanaryHits({ canary, onClose }: { canary: Canary; onClose: () => void }) {
  useLanguage();
  const [list, setList] = useState<CanaryHit[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>(null);

  const load = async (before: string | null) => {
    setBusy(true);
    try {
      const page = await canaryHits(canary.id, before);
      setList((list) => [...(before ? (list ?? []) : []), ...page.data]);
      setNext(page.continuationToken);
    } catch (e) {
      setResult({ tone: 'error', text: errorText(e) });
    } finally {
      setBusy(false);
    }
  };
  // Loads once when the dialog opens.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => void load(null), []);

  return (
    <Modal
      title={t('Treffer')}
      size="wide"
      onCancel={onClose}
      footer={
        <>
          <span className="spacer" />
          <Button onClick={onClose}>{t('Schließen')}</Button>
        </>
      }
    >
      <p className="dialog-lead mono">{target(canary)}</p>
      <ResultLine result={result} />
      <ul className="device-list">
        {list?.map((hit) => (
          <li key={hit.id} className="device">
            <Icon icon={ICONS.warning} size="lg" />
            <span className="device-text">
              <b>{hitText(hit)}</b>
              <small>
                {[
                  when(hit.date),
                  hit.ip,
                  hit.place,
                  hit.userAgent,
                  hit.blocked ? t('gesperrt') : null,
                  hit.spared ? t('nicht gesperrt (du hast dich von dort angemeldet)') : null,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </small>
            </span>
          </li>
        ))}
        {list?.length === 0 && <li className="empty-note">{t('Noch keine Treffer.')}</li>}
      </ul>
      {next && (
        <Button className="load-more" disabled={busy} onClick={() => void load(next)}>
          {busy ? t('Lädt …') : t('Mehr laden')}
        </Button>
      )}
    </Modal>
  );
}
