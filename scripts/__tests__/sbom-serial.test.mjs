import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  attestProblems,
  sbomSerialNumber,
  serializeSbom,
  URL_NAMESPACE,
  uuidV5,
  withSerialNumber,
} from '../sbom-serial.mjs';

// Shaped like the SBOMs attached to the 0.15.0 releases, which have no
// serialNumber because of --output-reproducible.
function releasedSbom(name = '@pqc-sdk/core', version = '0.15.0') {
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      component: {
        type: 'library',
        name: name.split('/')[1],
        group: name.split('/')[0],
        version,
        'bom-ref': `${name}@${version}`,
      },
    },
    components: [],
    dependencies: [],
  };
}

// The check in actions/attest (checkIsCycloneDX) that rejected 0.15.0.
function attestAccepts(bom) {
  return Boolean(bom.bomFormat && bom.serialNumber && bom.specVersion);
}

test('uuidV5 matches the published UUIDv5 test vector', () => {
  // DNS namespace, "www.example.com" (RFC 9562 Appendix A.4).
  assert.equal(
    uuidV5('6ba7b810-9dad-11d1-80b4-00c04fd430c8', 'www.example.com'),
    '2ed6657d-e927-568b-95e1-2665a8aea6a2',
  );
});

test('uuidV5 rejects a namespace that is not a UUID', () => {
  assert.throws(() => uuidV5('not-a-uuid', 'x'), /not a UUID/);
});

test('the serial number is a deterministic version-5 urn:uuid per name and version', () => {
  const serial = sbomSerialNumber('@pqc-sdk/core', '0.15.0');
  assert.equal(serial, sbomSerialNumber('@pqc-sdk/core', '0.15.0'));
  assert.equal(serial, `urn:uuid:${uuidV5(URL_NAMESPACE, 'pkg:npm/@pqc-sdk/core@0.15.0')}`);
  assert.match(
    serial,
    /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
  assert.notEqual(serial, sbomSerialNumber('@pqc-sdk/core', '0.15.1'));
  assert.notEqual(serial, sbomSerialNumber('@pqc-sdk/cli', '0.15.0'));
});

test('the released 0.15.0 SBOM shape is what actions/attest rejected', () => {
  const bom = releasedSbom();
  assert.equal(attestAccepts(bom), false);
  assert.deepEqual(attestProblems(bom), ['serialNumber is missing or is not a urn:uuid']);
});

test('withSerialNumber gives an SBOM with every field actions/attest requires', () => {
  const bom = withSerialNumber(releasedSbom(), '@pqc-sdk/core', '0.15.0');
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assert.equal(bom.serialNumber, sbomSerialNumber('@pqc-sdk/core', '0.15.0'));
  assert.deepEqual(attestProblems(bom), []);
  assert.equal(attestAccepts(bom), true);
});

test('withSerialNumber puts serialNumber after specVersion and changes nothing else', () => {
  const before = releasedSbom('@pqc-sdk/mcp-server', '0.7.0');
  const after = withSerialNumber(before, '@pqc-sdk/mcp-server', '0.7.0');
  assert.deepEqual(Object.keys(after), [
    '$schema',
    'bomFormat',
    'specVersion',
    'serialNumber',
    'version',
    'metadata',
    'components',
    'dependencies',
  ]);
  const { serialNumber, ...rest } = after;
  assert.ok(serialNumber);
  assert.deepEqual(rest, before);
  assert.equal(before.serialNumber, undefined, 'the input is not modified');
});

test('withSerialNumber is idempotent and its output is byte-for-byte reproducible', () => {
  const once = withSerialNumber(releasedSbom(), '@pqc-sdk/core', '0.15.0');
  const twice = withSerialNumber(once, '@pqc-sdk/core', '0.15.0');
  assert.equal(serializeSbom(twice), serializeSbom(once));
  assert.equal(
    serializeSbom(withSerialNumber(releasedSbom(), '@pqc-sdk/core', '0.15.0')),
    serializeSbom(once),
  );
  assert.ok(!serializeSbom(once).endsWith('\n'));
});

test('withSerialNumber refuses a different existing serial number', () => {
  const bom = { ...releasedSbom(), serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79' };
  assert.throws(() => withSerialNumber(bom, '@pqc-sdk/core', '0.15.0'), /expected urn:uuid:/);
});

test('withSerialNumber refuses an SBOM for another package or version', () => {
  assert.throws(
    () => withSerialNumber(releasedSbom('@pqc-sdk/core', '0.14.2'), '@pqc-sdk/core', '0.15.0'),
    /main component/,
  );
  assert.throws(
    () => withSerialNumber(releasedSbom('@pqc-sdk/cli', '0.15.0'), '@pqc-sdk/core', '0.15.0'),
    /main component/,
  );
});

test('withSerialNumber refuses a document that is not CycloneDX', () => {
  const bom = { ...releasedSbom(), bomFormat: 'SPDX' };
  assert.throws(() => withSerialNumber(bom, '@pqc-sdk/core', '0.15.0'), /bomFormat/);
  const noSpec = { ...releasedSbom() };
  delete noSpec.specVersion;
  assert.throws(() => withSerialNumber(noSpec, '@pqc-sdk/core', '0.15.0'), /specVersion/);
});
