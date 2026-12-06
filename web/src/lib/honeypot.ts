/**
 * The honeypot (docs/uwu-api.md §25): canaries for every user, decoys and trap addresses for the
 * admin. A decoy's account and its made-up vault are built here in the browser, so the server
 * never sees the decoy password.
 */

import { DEFAULT_KDFS, kdfText, type Kdf } from './account';
import type { Draft } from './api';
import { call, callJson } from './web/core';
import { request } from './web/http';

type List<T> = { data: T[]; continuationToken: string | null };

// ── Canaries (auth user) ──────────────────────────────────

export type CanaryType = 'link' | 'login';

export type Canary = {
  id: string;
  type: CanaryType;
  url: string | null;
  email: string | null;
  created: string;
  hits: number;
  lastHit: string | null;
};

export type CanaryHit = {
  id: string;
  date: string;
  event: 'opened' | 'submitted' | 'login';
  ip: string;
  place: string | null;
  userAgent: string | null;
  username: string | null;
  blocked: boolean;
  spared: boolean;
};

const canaryBase = '/uwu/v1/honeypot/canaries';

export const canaries = () => request<List<Canary> & { limit: number }>(canaryBase);
export const createCanary = (type: CanaryType) => request<Canary>(canaryBase, { body: { type } });
export const deleteCanary = (id: string) =>
  request(`${canaryBase}/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const canaryHits = (id: string, before: string | null = null) =>
  request<List<CanaryHit>>(`${canaryBase}/${encodeURIComponent(id)}/hits?${page(before, 50)}`);

function page(before: string | null, limit: number, extra: Record<string, string> = {}) {
  const query = new URLSearchParams({ ...extra, limit: String(limit) });
  if (before) query.set('before', before);
  return query.toString();
}

// ── Admin (auth admin) ────────────────────────────────────

export type HoneypotSettings = {
  blockIps: boolean;
  blockDays: number;
  canariesPerUser: number;
  canaryDomain: string | null;
};

export type HoneypotOverview = {
  settings: HoneypotSettings;
  decoys: number;
  traps: number;
  canaries: number;
  hits24h: number;
  /** `forwardingUnchecked`: no trusted proxy is set, so the honeypot records but never blocks. */
  warning: 'forwardingUnchecked' | null;
};

export type Decoy = {
  id: string;
  email: string;
  note: string | null;
  created: string;
  reset: string | null;
  hits: number;
  lastHit: string | null;
  actions: number;
};

export type Trap = {
  id: string;
  email: string;
  note: string | null;
  /** The canary the address belongs to; such a trap can't be deleted here. */
  canary: string | null;
  created: string;
  hits: number;
  lastHit: string | null;
};

export type HitKind = 'decoy' | 'trap' | 'canary';

export type Hit = {
  id: string;
  date: string;
  kind: HitKind;
  event: string;
  target: string;
  targetEmail: string | null;
  ip: string;
  place: string | null;
  userAgent: string | null;
  clientName: string | null;
  clientVersion: string | null;
  deviceName: string | null;
  deviceType: number | null;
  username: string | null;
  blocked: boolean;
  spared: boolean;
};

export type DecoyAction = {
  id: string;
  date: string;
  decoy: string;
  decoyEmail: string;
  ip: string;
  place: string | null;
  method: string;
  route: string;
  status: number;
  userAgent: string | null;
};

const admin = '/uwu/v1/admin/honeypot';

export const honeypot = () => request<HoneypotOverview>(admin);
export const saveHoneypotSettings = (settings: Partial<HoneypotSettings>) =>
  request<HoneypotOverview>(`${admin}/settings`, { method: 'PUT', body: settings });
export const decoys = () => request<List<Decoy>>(`${admin}/decoys`).then((list) => list.data);
export const deleteDecoy = (id: string) =>
  request(`${admin}/decoys/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const resetDecoy = (id: string) =>
  request(`${admin}/decoys/${encodeURIComponent(id)}/reset`, { body: {} });
export const traps = () => request<List<Trap>>(`${admin}/traps`).then((list) => list.data);
export const createTrap = (email: string, note: string) =>
  request<Trap>(`${admin}/traps`, { body: { email, note: note.trim() || null } });
export const deleteTrap = (id: string) =>
  request(`${admin}/traps/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const hits = (kind: HitKind | '', before: string | null = null) =>
  request<List<Hit>>(`${admin}/hits?${page(before, 100, kind ? { kind } : {})}`);
export const decoyActions = (decoy: string, before: string | null = null) =>
  request<List<DecoyAction>>(`${admin}/actions?${page(before, 100, decoy ? { decoy } : {})}`);

// ── The made-up vault of a decoy ──────────────────────────

export type Language = 'de' | 'en';

/** A number in [0, 1); tests pass a seeded one. */
export type Random = () => number;

export const cryptoRandom: Random = () =>
  (crypto.getRandomValues(new Uint32Array(1))[0] ?? 0) / 2 ** 32;

type LoginTemplate = { name: string; host: string; user: 'email' | 'name' };

/*
 * shortcut: every address is a subdomain of example.com/.net/.org, which a careful attacker can
 * spot; real-looking domains would need ones nobody owns or ones this server owns.
 */
const TEMPLATES = {
  de: {
    folders: ['Bank', 'Arbeit', 'Einkaufen', 'Privat', 'Familie', 'Spiele'],
    logins: [
      { name: 'Webmail', host: 'mail.example.com', user: 'email' },
      { name: 'Online-Banking', host: 'bank.example.net', user: 'name' },
      { name: 'Cloud-Speicher', host: 'cloud.example.org', user: 'email' },
      { name: 'Versandhandel', host: 'shop.example.com', user: 'email' },
      { name: 'Streaming', host: 'tv.example.net', user: 'email' },
      { name: 'Forum', host: 'forum.example.org', user: 'name' },
      { name: 'Router', host: 'router.example.net', user: 'name' },
      { name: 'VPN Arbeit', host: 'vpn.example.com', user: 'name' },
      { name: 'Krankenkasse', host: 'kasse.example.org', user: 'email' },
      { name: 'Steuer-Portal', host: 'steuer.example.net', user: 'email' },
      { name: 'Soziales Netzwerk', host: 'social.example.com', user: 'email' },
      { name: 'Bahn-Tickets', host: 'tickets.example.org', user: 'email' },
      { name: 'Mobilfunk', host: 'mobil.example.com', user: 'email' },
      { name: 'Spiele-Konto', host: 'games.example.net', user: 'name' },
    ] as LoginTemplate[],
    notes: [
      { name: 'WLAN zu Hause', text: 'Netz: Zuhause-5G\nPasswort: {password}' },
      { name: 'PIN Bankkarte', text: 'PIN: {pin}' },
      { name: 'Wiederherstellungscodes', text: '{codes}' },
      { name: 'Alarmanlage', text: 'Code: {pin}\nNotfall: {pin2}' },
      { name: 'Software-Lizenz', text: 'Schlüssel: {codes}' },
    ],
    words: ['Sommer', 'Sonne', 'Katze', 'Fussball', 'Hamburg', 'Bello', 'Schatz', 'Urlaub'],
    streets: ['Lindenstraße', 'Gartenweg', 'Am Bach', 'Bahnhofstraße', 'Kirchplatz'],
    cities: [
      ['20095', 'Hamburg'],
      ['04109', 'Leipzig'],
      ['50667', 'Köln'],
      ['80331', 'München'],
    ],
    country: 'Deutschland',
    identity: 'Meine Daten',
    titles: ['Frau', 'Herr'],
  },
  en: {
    folders: ['Banking', 'Work', 'Shopping', 'Personal', 'Family', 'Games'],
    logins: [
      { name: 'Webmail', host: 'mail.example.com', user: 'email' },
      { name: 'Online banking', host: 'bank.example.net', user: 'name' },
      { name: 'Cloud storage', host: 'cloud.example.org', user: 'email' },
      { name: 'Online shop', host: 'shop.example.com', user: 'email' },
      { name: 'Streaming', host: 'tv.example.net', user: 'email' },
      { name: 'Forum', host: 'forum.example.org', user: 'name' },
      { name: 'Router', host: 'router.example.net', user: 'name' },
      { name: 'Work VPN', host: 'vpn.example.com', user: 'name' },
      { name: 'Health insurance', host: 'health.example.org', user: 'email' },
      { name: 'Tax portal', host: 'tax.example.net', user: 'email' },
      { name: 'Social network', host: 'social.example.com', user: 'email' },
      { name: 'Train tickets', host: 'tickets.example.org', user: 'email' },
      { name: 'Phone contract', host: 'mobile.example.com', user: 'email' },
      { name: 'Gaming account', host: 'games.example.net', user: 'name' },
    ] as LoginTemplate[],
    notes: [
      { name: 'Home Wi-Fi', text: 'Network: Home-5G\nPassword: {password}' },
      { name: 'Debit card PIN', text: 'PIN: {pin}' },
      { name: 'Recovery codes', text: '{codes}' },
      { name: 'Alarm system', text: 'Code: {pin}\nDuress: {pin2}' },
      { name: 'Software licence', text: 'Key: {codes}' },
    ],
    words: ['Summer', 'Sunshine', 'Dragon', 'Football', 'Charlie', 'Monkey', 'Buddy', 'Holiday'],
    streets: ['Oak Street', 'Mill Lane', 'Church Road', 'High Street', 'Park Avenue'],
    cities: [
      ['10001', 'Springfield'],
      ['20002', 'Riverside'],
      ['30003', 'Fairview'],
      ['40004', 'Greenville'],
    ],
    country: 'United States',
    identity: 'My details',
    titles: ['Ms', 'Mr'],
  },
} satisfies Record<Language, unknown>;

/** Public test numbers of the card networks, never a real card. */
const CARDS = [
  { brand: 'Visa', number: '4111111111111111' },
  { brand: 'Mastercard', number: '5555555555554444' },
  { brand: 'Visa', number: '4012888888881881' },
];

export type FakeVault = {
  folders: string[];
  /** `folder` is an index into `folders`. */
  items: { folder: number | null; draft: Draft }[];
};

/**
 * A made-up vault for a decoy: a random mix of the templates in its language, so no two decoys
 * look alike — logins with weak, partly reused passwords, a few notes, a card, an identity.
 */
export function fakeVault(
  input: { email: string; name: string; language: Language },
  random: Random,
): FakeVault {
  const tpl = TEMPLATES[input.language];
  const int = (n: number) => Math.floor(random() * n);
  const pick = <T>(list: readonly T[]) => list[int(list.length)] as T;
  const shuffled = <T>(list: readonly T[]) => {
    const copy = [...list];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = int(i + 1);
      [copy[i], copy[j]] = [copy[j] as T, copy[i] as T];
    }
    return copy;
  };
  const digits = (n: number) => Array.from({ length: n }, () => int(10)).join('');
  const code = () => Array.from({ length: 4 }, () => digits(4)).join('-');
  const [first = 'Alex', ...rest] = input.name.trim().split(/\s+/);
  const last = rest.join(' ') || 'Muster';
  const handle = `${first}.${last}`.toLowerCase().replace(/[^a-z0-9.]/g, '');
  // People reuse a few passwords: two or three for everything.
  const passwords = Array.from(
    { length: 2 + int(2) },
    () => `${pick(tpl.words)}${1970 + int(40)}${pick(['!', '?', '.', '#', ''])}`,
  );

  const folders = shuffled(tpl.folders).slice(0, 2 + int(3));
  const folder = () => (random() < 0.7 ? int(folders.length) : null);
  const base = (kind: Draft['kind'], name: string): Draft => ({
    kind,
    name,
    favorite: false,
    reprompt: false,
    folderId: null,
    fields: [],
  });
  const items: FakeVault['items'] = [];

  for (const login of shuffled(tpl.logins).slice(0, 6 + int(6))) {
    items.push({
      folder: folder(),
      draft: {
        ...base('login', login.name),
        favorite: random() < 0.15,
        login: {
          username: login.user === 'email' ? input.email : handle,
          password: pick(passwords),
          uris: [{ uri: `https://${login.host}/`, match: null }],
        },
      },
    });
  }
  for (const note of shuffled(tpl.notes).slice(0, 1 + int(3))) {
    const text = note.text
      .replace('{password}', `${pick(tpl.words)}${digits(6)}`)
      .replace('{pin2}', digits(4))
      .replace('{pin}', digits(4))
      .replace('{codes}', Array.from({ length: 4 }, code).join('\n'));
    items.push({ folder: folder(), draft: { ...base('note', note.name), notes: text } });
  }
  const card = pick(CARDS);
  items.push({
    folder: folder(),
    draft: {
      ...base('card', card.brand),
      card: {
        cardholderName: input.name.trim() || `${first} ${last}`,
        brand: card.brand,
        number: card.number,
        expMonth: String(1 + int(12)),
        expYear: String(new Date().getFullYear() + 1 + int(4)),
        code: digits(3),
      },
    },
  });
  const [postalCode = '', city = ''] = pick(tpl.cities);
  items.push({
    folder: null,
    draft: {
      ...base('identity', tpl.identity),
      identity: {
        title: pick(tpl.titles),
        firstName: first,
        lastName: last,
        email: input.email,
        address1: `${pick(tpl.streets)} ${1 + int(80)}`,
        postalCode,
        city,
        country: tpl.country,
      },
    },
  });
  return { folders, items: shuffled(items) };
}

export type DecoyInput = {
  email: string;
  name: string;
  note: string;
  password: string;
  language: Language;
};

/**
 * The seed of §25.3: keys made as for a registration, then the fake vault sealed with them. The
 * module holds the decoy's user key only for this; the portal keeps no vault open, so locking
 * afterwards loses nothing.
 */
export async function decoySeed(
  input: DecoyInput,
  vault: FakeVault,
  kdf: Kdf = DEFAULT_KDFS.argon2id,
): Promise<Record<string, unknown>> {
  const email = input.email.trim();
  const pair = await crypto.subtle.generateKey(
    {
      name: 'RSA-OAEP',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-1',
    },
    true,
    ['encrypt', 'decrypt'],
  );
  const base64 = (buffer: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const publicKey = base64(await crypto.subtle.exportKey('spki', pair.publicKey));
  const privateKey = base64(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  const kdfJson = kdfText(kdf);
  try {
    const made = await callJson<{ hash: string; key: string; encryptedPrivateKey: string }>(
      (core) => core.newAccount(email, input.password, kdfJson, privateKey),
    );
    await call((core) => {
      core.deriveLogin(email, input.password, kdfJson);
      core.unlock(email, kdfJson, made.key);
    });
    const now = new Date().toISOString();
    const folders = await call((core) =>
      vault.folders.map((name) => ({ id: crypto.randomUUID(), name: core.encryptText(name) })),
    );
    const ciphers = await call((core) =>
      vault.items.map(({ folder, draft }) => {
        const folderId = folder === null ? null : (folders[folder]?.id ?? null);
        return JSON.parse(
          core.sealDraft('', JSON.stringify({ ...draft, folderId }), now),
        ) as unknown;
      }),
    );
    return {
      email,
      name: input.name.trim() || null,
      note: input.note.trim() || null,
      kdfMemory: null,
      kdfParallelism: null,
      ...(JSON.parse(kdfJson) as Record<string, number>),
      masterPasswordHash: made.hash,
      key: made.key,
      keys: { publicKey, encryptedPrivateKey: made.encryptedPrivateKey },
      folders,
      ciphers,
    };
  } finally {
    await call((core) => core.lock());
  }
}

export async function createDecoy(input: DecoyInput): Promise<Decoy> {
  const body = await decoySeed(input, fakeVault(input, cryptoRandom));
  return request<Decoy>(`${admin}/decoys`, { body });
}
