import { Button, Section, SettingRow, Switch, Tag } from '@uwusuite/design';
import { useCallback, useEffect, useState } from 'react';
import { EmptyNote } from '../components/NyuStates';
import {
  ButtonRow,
  Callout,
  Field,
  FormRow,
  Modal,
  Select,
  Table,
  TextField,
} from '../components/ui';
import { errorText } from '../lib/errors';
import { when } from '../lib/format';
import {
  createDecoy,
  createTrap,
  decoyActions,
  decoys,
  deleteDecoy,
  deleteTrap,
  hits,
  honeypot,
  resetDecoy,
  saveHoneypotSettings,
  traps,
  type Decoy,
  type DecoyAction,
  type Hit,
  type HitKind,
  type HoneypotOverview,
  type Language,
  type Trap,
} from '../lib/honeypot';
import { N_, t, useLanguage } from '../lib/i18n';
import { toast } from '../lib/toast';

const KIND_LABEL: Record<HitKind, string> = {
  decoy: N_('Köder-Konto'),
  trap: N_('Fallen-Adresse'),
  canary: N_('Kanarienvogel'),
};

/**
 * *Sicherheit → Honeypot*: decoy accounts with a made-up vault, trap addresses, the settings for
 * blocking, and the logs of who walked into them and what they did inside a decoy.
 */
export function Honeypot() {
  useLanguage();
  const [overview, setOverview] = useState<HoneypotOverview | null>(null);
  const [decoyList, setDecoys] = useState<Decoy[] | null>(null);
  const [trapList, setTraps] = useState<Trap[] | null>(null);
  const [actionsOf, setActionsOf] = useState('');

  const load = useCallback(() => {
    const fail = (e: unknown) => toast(errorText(e), 'error');
    honeypot().then(setOverview, fail);
    decoys().then(setDecoys, fail);
    traps().then(setTraps, fail);
  }, []);
  useEffect(load, [load]);

  return (
    <div className="stack">
      <p className="section-lead">
        {t(
          'Köder-Konten und Fallen-Adressen benutzt niemand, der hier zu Recht ein Konto hat. Wer sich damit anmeldet, hat die Daten irgendwo abgegriffen: Er landet in einem abgeschotteten Konto mit erfundenem Tresor, und seine Adresse wird für echte Konten gesperrt.',
        )}
      </p>
      {overview?.warning === 'forwardingUnchecked' && (
        <Callout tone="warning" title={t('Sperren sind aus')}>
          {t(
            'Weitergeleitete Adressen werden von jedem Absender geglaubt, weil kein vertrauenswürdiger Proxy eingetragen ist. Darum schreibt der Honeypot Treffer nur mit und sperrt keine Adressen. Setz UWULOCK_TRUSTED_PROXIES auf deinen Reverse-Proxy, damit Sperren greifen.',
          )}
        </Callout>
      )}
      {overview && <SettingsSection overview={overview} onSaved={setOverview} />}
      <DecoySection list={decoyList} onChanged={load} onShowActions={(id) => setActionsOf(id)} />
      <TrapSection list={trapList} onChanged={load} />
      <HitSection />
      <ActionSection decoys={decoyList ?? []} decoy={actionsOf} onDecoy={setActionsOf} />
    </div>
  );
}

function SettingsSection({
  overview,
  onSaved,
}: {
  overview: HoneypotOverview;
  onSaved: (overview: HoneypotOverview) => void;
}) {
  const { settings } = overview;
  const [blockIps, setBlockIps] = useState(settings.blockIps);
  const [blockDays, setBlockDays] = useState(String(settings.blockDays));
  const [perUser, setPerUser] = useState(String(settings.canariesPerUser));
  const [domain, setDomain] = useState(settings.canaryDomain ?? '');
  const [busy, setBusy] = useState(false);

  const days = Number(blockDays);
  const daysBad = !Number.isInteger(days) || days < 1 || days > 365;
  const count = Number(perUser);
  const countBad = !Number.isInteger(count) || count < 0 || count > 100;

  const save = async () => {
    setBusy(true);
    try {
      onSaved(
        await saveHoneypotSettings({
          blockIps,
          blockDays: days,
          canariesPerUser: count,
          canaryDomain: domain.trim() || null,
        }),
      );
      toast(t('Gespeichert.'), 'info');
    } catch (e) {
      toast(errorText(e), 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section
      title={t('Einstellungen')}
      lead={t(
        '{decoys} Köder-Konten, {traps} Fallen-Adressen, {canaries} Kanarienvögel. Treffer in den letzten 24 Stunden: {hits}.',
        {
          decoys: overview.decoys,
          traps: overview.traps,
          canaries: overview.canaries,
          hits: overview.hits24h,
        },
      )}
    >
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          if (!daysBad && !countBad) void save();
        }}
      >
        <SettingRow
          label={t('Adressen sperren')}
          description={t(
            'Wer in eine Falle tappt, kommt von seiner Adresse aus nicht mehr an echte Konten. Bei Kanarienvögeln nicht, wenn sich der Besitzer in den letzten 30 Tagen von dort angemeldet hat.',
          )}
        >
          <Switch label={t('Adressen sperren')} checked={blockIps} onChange={setBlockIps} />
        </SettingRow>
        <FormRow min="narrow">
          <TextField
            label={t('Sperre in Tagen')}
            type="number"
            min={1}
            max={365}
            value={blockDays}
            onChange={setBlockDays}
            error={daysBad ? t('1 bis 365 Tage.') : undefined}
          />
          <TextField
            label={t('Kanarienvögel je Konto')}
            type="number"
            min={0}
            max={100}
            value={perUser}
            onChange={setPerUser}
            error={countBad ? t('0 bis 100.') : undefined}
            hint={t('0 schaltet neue ab, bestehende schlagen weiter an.')}
          />
        </FormRow>
        <TextField
          label={t('Domain für Kanarienvogel-Adressen')}
          value={domain}
          onChange={setDomain}
          mono
          spellCheck={false}
          autoCapitalize="off"
          placeholder="mail.example.com"
          hint={t('Leer: die Domain dieses Servers.')}
        />
        <ButtonRow end>
          <Button variant="primary" type="submit" disabled={busy || daysBad || countBad}>
            {t('Speichern')}
          </Button>
        </ButtonRow>
      </form>
    </Section>
  );
}

function DecoySection({
  list,
  onChanged,
  onShowActions,
}: {
  list: Decoy[] | null;
  onChanged: () => void;
  onShowActions: (id: string) => void;
}) {
  const [adding, setAdding] = useState(false);
  const [confirm, setConfirm] = useState<{ decoy: Decoy; what: 'delete' | 'reset' } | null>(null);

  const act = async () => {
    if (!confirm) return;
    const { decoy, what } = confirm;
    setConfirm(null);
    try {
      if (what === 'delete') await deleteDecoy(decoy.id);
      else await resetDecoy(decoy.id);
      toast(what === 'delete' ? t('Gelöscht.') : t('Zurückgesetzt.'), 'info');
      onChanged();
    } catch (e) {
      toast(errorText(e), 'error');
    }
  };

  return (
    <Section
      title={t('Köder-Konten')}
      lead={t(
        'Ein Konto mit erfundenem Tresor, dessen Zugangsdaten du absichtlich irgendwo liegen lässt. Der Tresor wird hier im Browser gebaut und verschlüsselt; der Server kennt das Passwort nie.',
      )}
    >
      <ButtonRow>
        <Button onClick={() => setAdding(true)}>{t('Köder-Konto anlegen …')}</Button>
      </ButtonRow>
      <Table
        label={t('Köder-Konten')}
        head={
          <>
            <th>{t('Adresse')}</th>
            <th>{t('Treffer')}</th>
            <th>{t('Notiz')}</th>
            <th>
              <span className="sr-only">{t('Aktionen')}</span>
            </th>
          </>
        }
      >
        {list?.map((decoy) => (
          <tr key={decoy.id}>
            <td>
              <span className="mono">{decoy.email}</span>
              <small>
                {t('angelegt {date}', { date: when(decoy.created) ?? '' })}
                {decoy.reset
                  ? ` · ${t('zurückgesetzt {date}', { date: when(decoy.reset) ?? '' })}`
                  : ''}
              </small>
            </td>
            <td>
              {decoy.hits}
              <small>
                {decoy.lastHit ? t('zuletzt {date}', { date: when(decoy.lastHit) ?? '' }) : '–'}
              </small>
            </td>
            <td>{decoy.note || '–'}</td>
            <td className="row-actions">
              <Button size="sm" onClick={() => onShowActions(decoy.id)}>
                {t('Aktionen ({n})', { n: decoy.actions })}
                <span className="sr-only">{decoy.email}</span>
              </Button>
              <Button size="sm" onClick={() => setConfirm({ decoy, what: 'reset' })}>
                {t('Zurücksetzen')}
                <span className="sr-only">{decoy.email}</span>
              </Button>
              <Button
                size="sm"
                variant="danger"
                onClick={() => setConfirm({ decoy, what: 'delete' })}
              >
                {t('Löschen')}
                <span className="sr-only">{decoy.email}</span>
              </Button>
            </td>
          </tr>
        ))}
      </Table>
      {list?.length === 0 && <EmptyNote>{t('Noch keine Köder-Konten.')}</EmptyNote>}
      {adding && (
        <DecoyDialog
          onClose={(made) => {
            setAdding(false);
            if (made) onChanged();
          }}
        />
      )}
      {confirm && (
        <Modal
          title={
            confirm.what === 'delete' ? t('Köder-Konto löschen?') : t('Köder-Konto zurücksetzen?')
          }
          tone="warning"
          onCancel={() => setConfirm(null)}
          footer={
            <>
              <span className="spacer" />
              <Button data-secondary onClick={() => setConfirm(null)}>
                {t('Abbrechen')}
              </Button>
              <Button variant="danger" onClick={() => void act()}>
                {confirm.what === 'delete' ? t('Löschen') : t('Zurücksetzen')}
              </Button>
            </>
          }
        >
          <p className="dialog-lead">
            {confirm.what === 'delete'
              ? t(
                  '{email} und sein abgeschottetes Konto sind danach weg. Treffer und Aktionen bleiben im Protokoll.',
                  { email: confirm.decoy.email },
                )
              : t(
                  '{email} wird aus dem ursprünglichen Tresor neu gebaut. Was der Angreifer geändert hat, ist weg, und seine Sitzungen enden.',
                  { email: confirm.decoy.email },
                )}
          </p>
        </Modal>
      )}
    </Section>
  );
}

function DecoyDialog({ onClose }: { onClose: (made: boolean) => void }) {
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [note, setNote] = useState('');
  const [password, setPassword] = useState('');
  const [language, setLanguage] = useState<Language>('de');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const decoy = await createDecoy({
        email: email.trim(),
        name: name.trim(),
        note,
        password,
        language,
      });
      toast(t('Angelegt: {email}', { email: decoy.email }), 'info');
      onClose(true);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
    }
  };

  return (
    <Modal
      title={t('Köder-Konto anlegen')}
      onCancel={() => onClose(false)}
      footer={
        <>
          <span className="spacer" />
          <Button data-secondary onClick={() => onClose(false)}>
            {t('Abbrechen')}
          </Button>
          <Button
            variant="primary"
            type="submit"
            form="decoy-form"
            disabled={busy || !email.trim() || !password}
          >
            {busy ? t('Baut den Tresor …') : t('Anlegen')}
          </Button>
        </>
      }
    >
      <form
        id="decoy-form"
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          if (email.trim() && password) void submit();
        }}
      >
        <p className="dialog-lead">
          {t(
            'Der Tresor bekommt erfundene Logins, Notizen, eine Testkarte und eine Identität. Alle Adressen darin liegen unter example.com, example.net und example.org.',
          )}
        </p>
        <TextField
          label={t('E-Mail-Adresse')}
          type="email"
          value={email}
          onChange={setEmail}
          autoComplete="off"
          spellCheck={false}
          placeholder="anna.berg@example.com"
          required
        />
        <TextField label={t('Name')} value={name} onChange={setName} autoComplete="off" />
        <TextField
          label={t('Passwort des Köders')}
          type="text"
          mono
          value={password}
          onChange={setPassword}
          autoComplete="off"
          spellCheck={false}
          hint={t('Das Passwort, das du liegen lässt. Ruhig eines, das schwach aussieht.')}
          required
        />
        <TextField
          label={t('Notiz')}
          value={note}
          onChange={setNote}
          hint={t('Nur für dich: wo du die Zugangsdaten ausgelegt hast.')}
        />
        <Field label={t('Sprache des Tresors')}>
          <Select
            value={language}
            onChange={setLanguage}
            options={[
              { value: 'de', label: t('Deutsch') },
              { value: 'en', label: t('Englisch') },
            ]}
          />
        </Field>
        {error && (
          <p className="field-error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Modal>
  );
}

function TrapSection({ list, onChanged }: { list: Trap[] | null; onChanged: () => void }) {
  const [email, setEmail] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [deleting, setDeleting] = useState<Trap | null>(null);

  const add = async () => {
    setBusy(true);
    try {
      await createTrap(email.trim(), note);
      setEmail('');
      setNote('');
      onChanged();
    } catch (e) {
      toast(errorText(e), 'error');
    } finally {
      setBusy(false);
    }
  };

  const remove = async (trap: Trap) => {
    setDeleting(null);
    try {
      await deleteTrap(trap.id);
      toast(t('Gelöscht.'), 'info');
      onChanged();
    } catch (e) {
      toast(errorText(e), 'error');
    }
  };

  return (
    <Section
      title={t('Fallen-Adressen')}
      lead={t(
        'Adressen ohne Konto dahinter. Jeder Anmeldeversuch damit ist ein Treffer. Die Adressen der Kanarienvögel stehen auch hier, ohne ihren Besitzer.',
      )}
    >
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          if (email.trim()) void add();
        }}
      >
        <FormRow>
          <TextField
            label={t('E-Mail-Adresse')}
            type="email"
            value={email}
            onChange={setEmail}
            spellCheck={false}
            autoComplete="off"
            placeholder="admin@example.com"
          />
          <TextField label={t('Notiz')} value={note} onChange={setNote} />
        </FormRow>
        <ButtonRow end>
          <Button type="submit" disabled={busy || !email.trim()}>
            {t('Fallen-Adresse anlegen')}
          </Button>
        </ButtonRow>
      </form>
      <Table
        label={t('Fallen-Adressen')}
        head={
          <>
            <th>{t('Adresse')}</th>
            <th>{t('Treffer')}</th>
            <th>{t('Notiz')}</th>
            <th>
              <span className="sr-only">{t('Aktionen')}</span>
            </th>
          </>
        }
      >
        {list?.map((trap) => (
          <tr key={trap.id}>
            <td>
              <span className="mono">{trap.email}</span>
              <small>{t('angelegt {date}', { date: when(trap.created) ?? '' })}</small>
            </td>
            <td>
              {trap.hits}
              <small>
                {trap.lastHit ? t('zuletzt {date}', { date: when(trap.lastHit) ?? '' }) : '–'}
              </small>
            </td>
            <td>
              {trap.canary ? <Tag tone="neutral">{t('Kanarienvogel')}</Tag> : trap.note || '–'}
            </td>
            <td className="row-actions">
              {!trap.canary && (
                <Button size="sm" variant="danger" onClick={() => setDeleting(trap)}>
                  {t('Löschen')}
                  <span className="sr-only">{trap.email}</span>
                </Button>
              )}
            </td>
          </tr>
        ))}
      </Table>
      {list?.length === 0 && <EmptyNote>{t('Noch keine Fallen-Adressen.')}</EmptyNote>}
      {deleting && (
        <Modal
          title={t('Fallen-Adresse löschen?')}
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
            {t('Anmeldungen mit {email} sind danach keine Treffer mehr.', {
              email: deleting.email,
            })}
          </p>
        </Modal>
      )}
    </Section>
  );
}

/** A page of a log with "load more": loads again when `key` changes. */
function usePaged<T>(
  key: string,
  fetch: (before: string | null) => Promise<{ data: T[]; continuationToken: string | null }>,
) {
  const [list, setList] = useState<T[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const load = async (before: string | null) => {
    setBusy(true);
    try {
      const page = await fetch(before);
      setList((list) => [...(before ? (list ?? []) : []), ...page.data]);
      setNext(page.continuationToken);
    } catch (e) {
      toast(errorText(e), 'error');
    } finally {
      setBusy(false);
    }
  };
  // Loads again only when the filter changes.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => void load(null), [key]);
  const more = next ? (
    <Button className="load-more" disabled={busy} onClick={() => void load(next)}>
      {busy ? t('Lädt …') : t('Mehr laden')}
    </Button>
  ) : null;
  return { list, more };
}

function HitSection() {
  const [kind, setKind] = useState<HitKind | ''>('');
  const { list, more } = usePaged(kind, (before) => hits(kind, before));
  return (
    <Section title={t('Treffer')} lead={t('Wer in eine Falle getappt ist, neueste zuerst.')}>
      <Field label={t('Art')}>
        <Select
          value={kind}
          onChange={setKind}
          options={[
            { value: '', label: t('Alle') },
            { value: 'decoy', label: t(KIND_LABEL.decoy) },
            { value: 'trap', label: t(KIND_LABEL.trap) },
            { value: 'canary', label: t(KIND_LABEL.canary) },
          ]}
        />
      </Field>
      <Table
        label={t('Treffer')}
        head={
          <>
            <th>{t('Zeit')}</th>
            <th>{t('Falle')}</th>
            <th>{t('Von')}</th>
            <th>{t('Folge')}</th>
          </>
        }
      >
        {list?.map((hit) => (
          <tr key={hit.id}>
            <td>
              {when(hit.date)}
              <small>{hit.event}</small>
            </td>
            <td>
              {t(KIND_LABEL[hit.kind])}
              <small className="mono">{hit.targetEmail ?? hit.target}</small>
              {hit.username && (
                <small>{t('eingegeben: {username}', { username: hit.username })}</small>
              )}
            </td>
            <td>
              <span className="mono">{hit.ip}</span>
              <small>{[hit.place, clientText(hit)].filter(Boolean).join(' · ')}</small>
            </td>
            <td>
              {hit.blocked
                ? t('gesperrt')
                : hit.spared
                  ? t('nicht gesperrt (Besitzer meldet sich von dort an)')
                  : '–'}
            </td>
          </tr>
        ))}
      </Table>
      {list?.length === 0 && <EmptyNote mood="happy">{t('Noch keine Treffer.')}</EmptyNote>}
      {more}
    </Section>
  );
}

const clientText = (hit: Hit) =>
  [hit.clientName, hit.clientVersion, hit.deviceName].filter(Boolean).join(' ') || hit.userAgent;

function ActionSection({
  decoys,
  decoy,
  onDecoy,
}: {
  decoys: Decoy[];
  decoy: string;
  onDecoy: (id: string) => void;
}) {
  const { list, more } = usePaged<DecoyAction>(decoy, (before) => decoyActions(decoy, before));
  return (
    <Section
      title={t('Aktionen in Köder-Konten')}
      lead={t('Was Angreifer in den abgeschotteten Konten getan haben, neueste zuerst.')}
    >
      <Field label={t('Köder-Konto')}>
        <Select
          value={decoy}
          onChange={onDecoy}
          options={[
            { value: '', label: t('Alle') },
            ...decoys.map((d) => ({ value: d.id, label: d.email })),
          ]}
        />
      </Field>
      <Table
        label={t('Aktionen in Köder-Konten')}
        head={
          <>
            <th>{t('Zeit')}</th>
            <th>{t('Köder-Konto')}</th>
            <th>{t('Anfrage')}</th>
            <th>{t('Von')}</th>
          </>
        }
      >
        {list?.map((action) => (
          <tr key={action.id}>
            <td>{when(action.date)}</td>
            <td className="mono">{action.decoyEmail}</td>
            <td>
              <span className="mono">
                {action.method} {action.route}
              </span>
              <small>{action.status}</small>
            </td>
            <td>
              <span className="mono">{action.ip}</span>
              <small>{[action.place, action.userAgent].filter(Boolean).join(' · ')}</small>
            </td>
          </tr>
        ))}
      </Table>
      {list?.length === 0 && <EmptyNote>{t('Noch keine Aktionen.')}</EmptyNote>}
      {more}
    </Section>
  );
}
