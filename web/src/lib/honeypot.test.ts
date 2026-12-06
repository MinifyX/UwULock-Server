import { beforeEach, describe, expect, it, vi } from 'vitest';
import { decoySeed, fakeVault, type FakeVault } from './honeypot';

const core = vi.hoisted(() => ({
  newAccount: vi.fn(() =>
    JSON.stringify({ hash: 'hash', key: 'key', encryptedPrivateKey: 'priv' }),
  ),
  deriveLogin: vi.fn(),
  unlock: vi.fn(),
  encryptText: vi.fn((text: string) => `enc(${text})`),
  sealDraft: vi.fn((_id: string, draft: string) => draft),
  lock: vi.fn(),
}));
vi.mock('./web/core', () => ({
  call: async <T>(work: (c: typeof core) => T) => work(core),
  callJson: async <T>(work: (c: typeof core) => string) => JSON.parse(work(core)) as T,
}));

/** Small seeded PRNG (mulberry32), so a vault can be rebuilt. */
function seeded(seed: number) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

const input = { email: 'anna@example.com', name: 'Anna Beispiel', language: 'de' as const };

describe('fakeVault', () => {
  it('is the same for the same seed and differs between seeds', () => {
    expect(fakeVault(input, seeded(1))).toEqual(fakeVault(input, seeded(1)));
    expect(fakeVault(input, seeded(1))).not.toEqual(fakeVault(input, seeded(2)));
  });

  it('holds only reserved domains, valid folders and every kind', () => {
    for (let seed = 0; seed < 50; seed++) {
      for (const language of ['de', 'en'] as const) {
        const vault = fakeVault({ ...input, language }, seeded(seed));
        for (const { folder, draft } of vault.items) {
          if (folder !== null) expect(folder).toBeLessThan(vault.folders.length);
          for (const { uri } of draft.login?.uris ?? [])
            expect(new URL(uri).hostname).toMatch(/(^|\.)example\.(com|net|org)$/);
        }
        const text = JSON.stringify(vault);
        for (const host of text.match(/[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|de)\b/g) ?? [])
          expect(host).toMatch(/(^|\.)example\.(com|net|org)$/);
        const kinds = new Set(vault.items.map((item) => item.draft.kind));
        expect([...kinds].sort()).toEqual(['card', 'identity', 'login', 'note']);
      }
    }
  });

  it('speaks the chosen language', () => {
    const de = fakeVault(input, seeded(3));
    const en = fakeVault({ ...input, language: 'en' }, seeded(3));
    const identity = (vault: FakeVault) => vault.items.find((i) => i.draft.kind === 'identity');
    expect(identity(de)?.draft.identity?.country).not.toEqual(
      identity(en)?.draft.identity?.country,
    );
  });
});

describe('decoySeed', () => {
  const vault: FakeVault = {
    folders: ['Bank', 'Privat'],
    items: [
      {
        folder: 1,
        draft: {
          kind: 'note',
          name: 'A',
          favorite: false,
          reprompt: false,
          folderId: null,
          fields: [],
        },
      },
      {
        folder: null,
        draft: {
          kind: 'note',
          name: 'B',
          favorite: false,
          reprompt: false,
          folderId: null,
          fields: [],
        },
      },
    ],
  };
  const decoy = { ...input, note: ' ', password: 'pw' };

  beforeEach(() => vi.clearAllMocks());

  it('seals the vault with fresh keys and locks afterwards', async () => {
    const seed = await decoySeed(decoy, vault);
    expect(seed).toMatchObject({
      email: 'anna@example.com',
      name: 'Anna Beispiel',
      note: null,
      masterPasswordHash: 'hash',
      key: 'key',
      keys: { encryptedPrivateKey: 'priv' },
    });
    const folders = seed.folders as { id: string; name: string }[];
    expect(folders.map((f) => f.name)).toEqual(['enc(Bank)', 'enc(Privat)']);
    const ciphers = seed.ciphers as { folderId: string | null }[];
    expect(ciphers.map((c) => c.folderId)).toEqual([folders[1]?.id, null]);
    expect(typeof (seed.keys as { publicKey: string }).publicKey).toBe('string');
    expect(core.unlock).toHaveBeenCalledWith('anna@example.com', expect.any(String), 'key');
    expect(core.lock).toHaveBeenCalledOnce();
  });

  it('locks even when sealing fails', async () => {
    core.sealDraft.mockImplementationOnce(() => {
      throw new Error('boom');
    });
    await expect(decoySeed(decoy, vault)).rejects.toThrow('boom');
    expect(core.lock).toHaveBeenCalledOnce();
  });
});
