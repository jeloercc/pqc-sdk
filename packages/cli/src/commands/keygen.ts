import { defineCommand } from 'citty';

import { friendlyRun } from '../errors.js';
import {
  assertSafeName,
  assertSupportedAlgorithm,
  ensureKeysIgnored,
  writeKeyPair,
} from '../keyfiles.js';
import { PROFILE_ARG, requireAllowedByProfile, resolveProfile } from '../profile.js';
import { item, ok, warn } from '../ui.js';

export const keygen = defineCommand({
  meta: {
    name: 'keygen',
    description: 'Generate a PQC key pair serialized as base64url',
  },
  args: {
    algorithm: {
      type: 'string',
      description:
        'Algorithm of the pair (x-wing, the X25519 + ML-KEM-768 hybrid, is the default; ' +
        'ml-kem-768 for the pure post-quantum KEM when FIPS certification scope or ' +
        'size/speed matter; ml-dsa-44/ml-dsa-65/ml-dsa-87 for signing, security ' +
        'category 2/3/5 respectively; slh-dsa-sha2-128s for opt-in hash-based ' +
        'signing, FIPS 205, with 7856-byte signatures and slow signing; mldsa65-ed25519 for ' +
        'the ML-DSA-65 + Ed25519 hybrid, RFC 10073). Default: x-wing, ' +
        'or ml-kem-1024 with --profile cnsa2',
    },
    profile: PROFILE_ARG,
    name: {
      type: 'string',
      description: 'Base file name for the key pair (default: the algorithm, e.g. ml-kem-768)',
    },
    out: {
      type: 'string',
      description: 'Output directory',
      default: 'keys',
    },
    force: {
      type: 'boolean',
      description: 'Reserved; existing key files cannot be overwritten',
      default: false,
    },
  },
  run: friendlyRun(async ({ args }) => {
    const profile = resolveProfile(args.profile);
    const requested = args.algorithm ?? (profile === undefined ? 'x-wing' : 'ml-kem-1024');
    const algorithm = assertSupportedAlgorithm(requested);
    requireAllowedByProfile(profile, algorithm);
    const baseName = args.name === undefined ? algorithm : assertSafeName(args.name);
    const ignored = await ensureKeysIgnored(process.cwd());
    const keys = await writeKeyPair(args.out, baseName, algorithm, args.force);

    ok(`${algorithm} pair generated${profile === undefined ? '' : ` (profile ${profile})`}:`);
    item(`public: ${keys.publicPath}`);
    item(`secret: ${keys.secretPath} (mode 0600)`);
    if (ignored.length > 0) {
      item(`.gitignore: added ${ignored.join(', ')} so secret keys are never committed`);
    }
    warn('The secret key must not be committed or leave this environment.');
  }),
});
