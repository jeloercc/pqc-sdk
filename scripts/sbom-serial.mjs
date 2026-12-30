/**
 * Deterministic CycloneDX `serialNumber` for the release SBOMs.
 *
 * `@cyclonedx/cyclonedx-npm --output-reproducible` leaves `serialNumber` out,
 * because a random one would make every run's SBOM different. `actions/attest`
 * only accepts a CycloneDX document that has `bomFormat`, `specVersion` and
 * `serialNumber` (its `checkIsCycloneDX`), so signing the 0.15.0 SBOMs failed
 * with "Unsupported SBOM format" (release run 52631024957).
 *
 * The serial number here is a UUIDv5 (RFC 9562 §5.5, SHA-1) of the package URL
 * `pkg:npm/<name>@<version>` in the RFC 9562 URL namespace. The same package
 * and version always get the same serial number, so the SBOM stays
 * reproducible. A different version gets a different one, as CycloneDX asks
 * of separate BOMs.
 *
 * Shared by scripts/release-sbom.mjs and the attest-published-release
 * workflow, so a release signed later carries the serial number a release-time
 * SBOM would have had.
 *
 * As a command, `node scripts/sbom-serial.mjs <file> <name> <version>` adds
 * the serial number to an SBOM file in place (see completeSbomFile).
 */

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// RFC 9562 §6.6 (formerly RFC 4122 Appendix C): the URL namespace.
export const URL_NAMESPACE = '6ba7b811-9dad-11d1-80b4-00c04fd430c8';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// CycloneDX 1.6 schema, `serialNumber`.
const SERIAL_RE =
  /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** UUIDv5 of `name` in `namespace` (a UUID string), lower-case. */
export function uuidV5(namespace, name) {
  if (!UUID_RE.test(namespace)) throw new Error(`not a UUID: ${namespace}`);
  const hash = createHash('sha1')
    .update(Buffer.from(namespace.replaceAll('-', ''), 'hex'))
    .update(name, 'utf8')
    .digest();
  const bytes = hash.subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50; // version 5
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 9562 variant
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/** `urn:uuid:` serial number for one published package version. */
export function sbomSerialNumber(name, version) {
  return `urn:uuid:${uuidV5(URL_NAMESPACE, `pkg:npm/${name}@${version}`)}`;
}

/**
 * The fields `actions/attest` checks before it accepts a CycloneDX SBOM, plus
 * the schema's serial-number pattern. Returns a list of problems; empty means
 * the SBOM can be attested.
 */
export function attestProblems(bom) {
  const problems = [];
  if (bom?.bomFormat !== 'CycloneDX') problems.push('bomFormat is not "CycloneDX"');
  if (typeof bom?.specVersion !== 'string' || bom.specVersion === '') {
    problems.push('specVersion is missing');
  }
  if (typeof bom?.serialNumber !== 'string' || !SERIAL_RE.test(bom.serialNumber)) {
    problems.push('serialNumber is missing or is not a urn:uuid');
  }
  return problems;
}

/**
 * Returns a copy of `bom` with the deterministic serial number for `name` and
 * `version`, placed right after `specVersion` as CycloneDX writes it. The
 * SBOM's main component must be `<name>@<version>`, and an existing serial
 * number must already be the deterministic one; anything else is an error.
 */
export function withSerialNumber(bom, name, version) {
  const mainRef = bom?.metadata?.component?.['bom-ref'];
  if (mainRef !== `${name}@${version}`) {
    throw new Error(`SBOM main component is ${JSON.stringify(mainRef)}, not ${name}@${version}`);
  }
  const serialNumber = sbomSerialNumber(name, version);
  if (bom.serialNumber !== undefined && bom.serialNumber !== serialNumber) {
    throw new Error(
      `${name}@${version}: SBOM has serialNumber ${bom.serialNumber}, expected ${serialNumber}`,
    );
  }
  const out = {};
  for (const [key, value] of Object.entries(bom)) {
    if (key === 'serialNumber') continue;
    out[key] = value;
    if (key === 'specVersion') out.serialNumber = serialNumber;
  }
  if (out.serialNumber === undefined) out.serialNumber = serialNumber;
  const problems = attestProblems(out);
  if (problems.length > 0) throw new Error(`${name}@${version}: ${problems.join('; ')}`);
  return out;
}

/** The SBOM as the release writes it: two-space JSON, no trailing newline. */
export function serializeSbom(bom) {
  return JSON.stringify(bom, null, 2);
}

const NAME_RE = /^@pqc-sdk\/[a-z0-9][a-z0-9-]*$/;
const VERSION_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$/;

/**
 * Adds the deterministic serial number to the SBOM in `file`, in place, for an
 * `@pqc-sdk/*` package `name` at `version`. Returns the serial number.
 */
export function completeSbomFile(file, name, version) {
  if (!NAME_RE.test(name)) throw new Error(`not an @pqc-sdk package name: ${name}`);
  if (!VERSION_RE.test(version)) throw new Error(`not a semver version: ${version}`);
  const bom = withSerialNumber(JSON.parse(readFileSync(file, 'utf8')), name, version);
  writeFileSync(file, serializeSbom(bom));
  return bom.serialNumber;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2);
  if (args.length !== 3) {
    console.error('usage: node scripts/sbom-serial.mjs <file> <name> <version>');
    process.exit(2);
  }
  try {
    console.log(completeSbomFile(...args));
  } catch (error) {
    console.error(`sbom-serial: ${error.message}`);
    process.exit(1);
  }
}
