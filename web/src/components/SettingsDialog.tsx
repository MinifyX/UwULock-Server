import { Button, NavIndicator, Segmented, SettingRow, Switch } from '@uwusuite/design';
import { useState } from 'react';
import pkg from '../../package.json';
import { lock, openProjectPage, type ProjectPage, type Status } from '../lib/api';
import { type AccountInfo } from '../lib/account';
import { useFeature, useServerInfo } from '../lib/branding';
import { N_, t, useLanguage } from '../lib/i18n';
import { updateSettings, useSettings, type AutoLock, type ClipboardClear } from '../lib/settings';
import { switchedOff, useSwitch } from '../lib/switches';
import { FontPicker } from './FontPicker';
import { Modal } from './Modal';
import { Nyu } from './nyu/Nyu';
import { AccountSettings } from './web/AccountSettings';
import { CanarySettings } from './web/CanarySettings';
import { DeviceSettings } from './web/DeviceSettings';
import { EmergencySettings } from './web/EmergencySettings';
import { PasskeySettings } from './web/PasskeySettings';
import { InviteSettings } from './web/InviteSettings';
import { MaskedSettings } from './web/MaskedSettings';
import { SecurityNotices } from './web/SecurityNotices';
import { TransferSettings } from './web/TransferSettings';
import { TravelSettings } from './web/TravelSettings';
import { TwoFactorSettings } from './web/TwoFactorSettings';

export type SettingsSection =
  | 'appearance'
  | 'security'
  | 'account'
  | 'two-factor'
  | 'passkeys'
  | 'emergency'
  | 'devices'
  | 'travel'
  | 'invite'
  | 'transfer'
  | 'masked'
  | 'canaries'
  | 'about';

const SECTIONS: { id: SettingsSection; label: string; needsLogin: boolean }[] = [
  { id: 'appearance', label: N_('Darstellung'), needsLogin: false },
  { id: 'security', label: N_('Sicherheit'), needsLogin: true },
  { id: 'account', label: N_('Konto'), needsLogin: true },
  { id: 'two-factor', label: N_('Zwei-Schritt-Anmeldung'), needsLogin: true },
  { id: 'passkeys', label: N_('Passkeys'), needsLogin: true },
  { id: 'emergency', label: N_('Notfallzugriff'), needsLogin: true },
  { id: 'devices', label: N_('Geräte'), needsLogin: true },
  { id: 'travel', label: N_('Reisemodus'), needsLogin: true },
  { id: 'invite', label: N_('Einladen'), needsLogin: true },
  { id: 'transfer', label: N_('Import & Export'), needsLogin: true },
  { id: 'masked', label: N_('Maskierte Adressen'), needsLogin: true },
  { id: 'canaries', label: N_('Kanarienvögel'), needsLogin: true },
  { id: 'about', label: N_('Über UwULock'), needsLogin: false },
];

type Props = {
  initial?: SettingsSection;
  status: Status;
  info: AccountInfo | null;
  onInfo: (info: AccountInfo | null) => void;
  onClose: () => void;
};

/** How things look; the admin portal shows it on its own, without what only the vault has. */
export function Appearance({ vault = true }: { vault?: boolean }) {
  const settings = useSettings();
  return (
    <>
      <SettingRow
        label="Sprache · Language"
        description="„System“ folgt der Sprache des Browsers. · “System” follows the browser."
      >
        <Segmented
          label="Sprache · Language"
          value={settings.language}
          onChange={(language) => updateSettings({ language })}
          options={[
            { value: 'system', label: 'System' },
            { value: 'de', label: 'Deutsch' },
            { value: 'en', label: 'English' },
          ]}
        />
      </SettingRow>
      <SettingRow label={t('Farbschema')}>
        <Segmented
          label={t('Farbschema')}
          value={settings.theme}
          onChange={(theme) => updateSettings({ theme })}
          options={[
            { value: 'system', label: t('System') },
            { value: 'light', label: t('Hell') },
            { value: 'dark', label: t('Dunkel') },
          ]}
        />
      </SettingRow>
      <SettingRow
        label={t('Schrift')}
        description={t(
          'Nyu mag UwU Sans am liebsten, aber du entscheidest. Gilt nur auf diesem Gerät.',
        )}
      >
        <FontPicker />
      </SettingRow>
      <SettingRow
        label={t('Animationen')}
        description={t('„System“ folgt der Einstellung des Systems.')}
      >
        <Segmented
          label={t('Animationen')}
          value={settings.motion}
          onChange={(motion) => updateSettings({ motion })}
          options={[
            { value: 'system', label: t('System') },
            { value: 'on', label: t('An') },
            { value: 'off', label: t('Aus') },
          ]}
        />
      </SettingRow>
      <SettingRow
        label={t('Kontrast')}
        description={t(
          '„Hoch“ macht Schrift, Ränder und den Fokus kräftiger. „System“ folgt dem Wunsch des Systems nach mehr Kontrast.',
        )}
      >
        <Segmented
          label={t('Kontrast')}
          value={settings.contrast}
          onChange={(contrast) => updateSettings({ contrast })}
          options={[
            { value: 'system', label: t('System') },
            { value: 'normal', label: t('Normal') },
            { value: 'high', label: t('Hoch') },
          ]}
        />
      </SettingRow>
      <SettingRow
        label={t('Kürzel mit einer Taste')}
        description={t(
          'Etwa ? für die Übersicht der Tastenkürzel. Schalte sie aus, wenn sie deiner Spracheingabe oder deinem Screenreader in die Quere kommen.',
        )}
      >
        {({ id, describedBy }) => (
          <Switch
            id={id}
            describedBy={describedBy}
            checked={settings.singleKeys}
            onChange={(singleKeys) => updateSettings({ singleKeys })}
          />
        )}
      </SettingRow>
      {vault && (
        <>
          <SettingRow
            label={t('Papierkorb zeigen')}
            description={t('Gelöschte Einträge in einem eigenen Bereich der Seitenleiste.')}
          >
            {({ id, describedBy }) => (
              <Switch
                id={id}
                describedBy={describedBy}
                checked={settings.showTrash}
                onChange={(showTrash) => updateSettings({ showTrash })}
              />
            )}
          </SettingRow>
          <SettingRow
            label={t('Website-Icons zeigen')}
            description={t(
              'Holt dieser Server von den Websites deiner Einträge. Eigene Icons zeigt der Tresor immer.',
            )}
          >
            {({ id, describedBy }) => (
              <Switch
                id={id}
                describedBy={describedBy}
                checked={settings.showIcons}
                onChange={(showIcons) => updateSettings({ showIcons })}
              />
            )}
          </SettingRow>
        </>
      )}
    </>
  );
}

function Security({ onClose, onSeen }: { onClose: () => void; onSeen: () => void }) {
  const settings = useSettings();
  const minutes = (n: number) => (n === 1 ? t('1 Minute') : t('{n} Minuten', { n }));
  return (
    <>
      <SettingRow
        label={t('Automatisch sperren')}
        description={t(
          'Nach so langer Zeit ohne Eingabe sperrt UwULock den Tresor und vergisst alles Entschlüsselte. Beim Neuladen oder Schließen des Tabs ist er immer gesperrt.',
        )}
      >
        {({ id, describedBy }) => (
          <select
            id={id}
            aria-describedby={describedBy}
            className="select"
            value={settings.autoLock}
            onChange={(e) => updateSettings({ autoLock: Number(e.target.value) as AutoLock })}
          >
            {([1, 5, 15, 30, 60, 240] as const).map((n) => (
              <option key={n} value={n}>
                {n < 60 ? minutes(n) : n === 60 ? t('1 Stunde') : t('{n} Stunden', { n: n / 60 })}
              </option>
            ))}
            <option value={0}>{t('Nie (nur beim Schließen des Tabs)')}</option>
          </select>
        )}
      </SettingRow>
      <SettingRow
        label={t('Zwischenablage leeren')}
        description={t(
          'Kopierte Werte verschwinden danach wieder, solange der Tab offen ist – aber nur, wenn inzwischen nichts anderes kopiert wurde.',
        )}
      >
        {({ id, describedBy }) => (
          <select
            id={id}
            aria-describedby={describedBy}
            className="select"
            value={settings.clipboardClear}
            onChange={(e) =>
              updateSettings({ clipboardClear: Number(e.target.value) as ClipboardClear })
            }
          >
            {([10, 30, 60, 120] as const).map((n) => (
              <option key={n} value={n}>
                {t('nach {n} Sekunden', { n })}
              </option>
            ))}
            <option value={0}>{t('Nie')}</option>
          </select>
        )}
      </SettingRow>
      <SettingRow label={t('Jetzt sperren')} description={t('Auch mit Strg+L.')}>
        <Button
          onClick={() => {
            onClose();
            void lock();
          }}
        >
          {t('Sperren')}
        </Button>
      </SettingRow>
      <SecurityNotices onSeen={onSeen} />
    </>
  );
}

function About() {
  useLanguage();
  const open = (page: ProjectPage) => void openProjectPage(page).catch(() => undefined);
  return (
    <div className="about">
      <Nyu size={88} mood="happy" title="Nyu" />
      <p className="about-name">
        <span>UwU</span>Lock
      </p>
      <p className="about-version">{t('Version {version}', { version: pkg.version })}</p>
      <p className="about-text">
        {t(
          'Der Web-Tresor von UwULock Server. Freie Software unter der GNU AGPL v3.0: Nutzen, ändern, weitergeben – geänderte Versionen bleiben offen, auch wenn sie nur als Dienst laufen. Kein Tracking.',
        )}
      </p>
      <p className="about-text">
        {t(
          'Spricht das Protokoll von Bitwarden und Vaultwarden, mit derselben Verschlüsselung wie die offiziellen Apps. Nicht verbunden mit Bitwarden Inc.',
        )}
      </p>
      <div className="about-actions">
        <Button onClick={() => open('source')}>{t('Quellcode auf GitHub')}</Button>
        <Button onClick={() => open('releases')}>{t('Versionen')}</Button>
        <Button onClick={() => open('license')}>{t('Lizenz')}</Button>
        <Button onClick={() => open('suite')}>UwUSuite</Button>
      </div>
    </div>
  );
}

export function SettingsDialog({ initial = 'appearance', status, info, onInfo, onClose }: Props) {
  useLanguage();
  const [section, setSection] = useState<SettingsSection>(initial);
  const loggedIn = status.state === 'unlocked';
  const masked = useFeature('masked-addresses');
  // Switched off on the server, masked addresses are not shown at all, a connection left over
  // or not.
  const maskedOff = switchedOff(useServerInfo(), 'masked-addresses');
  const travel = useSwitch('travel-mode');
  const honeypot = useSwitch('honeypot');
  const sections = SECTIONS.filter(
    (s) =>
      (loggedIn || !s.needsLogin) &&
      (s.id !== 'invite' || info?.mayInvite) &&
      (s.id !== 'travel' || travel || info?.travel?.enabled) &&
      (s.id !== 'canaries' || honeypot) &&
      // When an admin allowed a UwUMail server, or a connection is left from before, or the
      // apps' link asks for it (it then says what is missing).
      (s.id !== 'masked' ||
        (!maskedOff && (masked || info?.maskedConnected || initial === 'masked'))),
  );
  const unseen = info?.securityNoticesUnseen ?? 0;
  return (
    <Modal title={t('Einstellungen')} size="wide" onCancel={onClose}>
      <div className="settings">
        <nav className="settings-nav" aria-label={t('Bereiche')}>
          {sections.map(({ id, label }) => (
            <button
              key={id}
              type="button"
              aria-current={section === id ? 'page' : undefined}
              onClick={() => setSection(id)}
            >
              {t(label)}
              {id === 'security' && unseen > 0 && (
                <span className="badge" aria-label={t('{n} neue Hinweise', { n: unseen })}>
                  {unseen}
                </span>
              )}
            </button>
          ))}
          <NavIndicator />
        </nav>
        {/* A section of its own starts at its top, not where the last one was scrolled to. */}
        <div className="settings-content uwu-page" key={section}>
          {section === 'appearance' && <Appearance />}
          {section === 'security' && loggedIn && (
            <Security
              onClose={onClose}
              onSeen={() => onInfo(info && { ...info, securityNoticesUnseen: 0 })}
            />
          )}
          {section === 'account' && loggedIn && (
            <AccountSettings status={status} info={info} onInfo={onInfo} onClose={onClose} />
          )}
          {section === 'two-factor' && loggedIn && (
            <TwoFactorSettings status={status} info={info} onInfo={onInfo} />
          )}
          {section === 'passkeys' && loggedIn && <PasskeySettings />}
          {section === 'emergency' && loggedIn && <EmergencySettings mail={info?.mail ?? false} />}
          {section === 'devices' && loggedIn && <DeviceSettings onClose={onClose} />}
          {section === 'travel' && loggedIn && <TravelSettings info={info} />}
          {section === 'invite' && loggedIn && <InviteSettings />}
          {section === 'transfer' && loggedIn && <TransferSettings />}
          {section === 'masked' && loggedIn && <MaskedSettings onClose={onClose} />}
          {section === 'canaries' && loggedIn && honeypot && <CanarySettings />}
          {section === 'about' && <About />}
        </div>
      </div>
    </Modal>
  );
}
