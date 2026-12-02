import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import TwoslashFloatingVue from '@shikijs/vitepress-twoslash/client';
import { createSSRApp, h, resolveComponent } from 'vue';
import { renderToString } from 'vue/server-renderer';

async function popupIds({
  prefix,
  explicitId,
  plugin = TwoslashFloatingVue,
  theme = 'twoslash-query',
} = {}) {
  const app = createSSRApp({
    render() {
      const menu = resolveComponent('VMenu');
      return h(
        'main',
        ['first', 'second'].map((name, index) =>
          h(
            menu,
            {
              shown: true,
              theme,
              ...(index === 0 && explicitId ? { ariaId: explicitId } : {}),
            },
            {
              default: () => h('span', name),
              popper: () => h('code', `${name} type`),
            },
          ),
        ),
      );
    },
  });
  const warnings = [];
  app.config.warnHandler = (message) => warnings.push(message);
  if (prefix) app.config.idPrefix = prefix;
  app.use(plugin);
  const html = await renderToString(app);
  assert.deepEqual(warnings, [], 'Rendering tooltips must not emit Vue warnings');
  const ids = [...html.matchAll(/\bid="([^"]+)"[^>]*class="v-popper__popper/g)].map(
    (match) => match[1],
  );
  assert.equal(ids.length, 2, 'Both shown query popups must be server-rendered');
  assert.equal(new Set(ids).size, 2, 'Popup IDs must be unique within the page');
  return ids;
}

test('renders stable unique popup IDs across independent SSR requests', async () => {
  assert.deepEqual(await popupIds(), await popupIds());
});

test('keeps explicit popup IDs while generating stable IDs for other menus', async () => {
  const first = await popupIds({ explicitId: 'documented-query' });
  assert.equal(first[0], 'documented-query');
  assert.deepEqual(first, await popupIds({ explicitId: 'documented-query' }));
});

test('respects application ID prefixes without sharing request counters', async () => {
  const first = await popupIds({ prefix: 'first-docs-app' });
  const second = await popupIds({ prefix: 'second-docs-app' });
  assert.ok(first.every((id) => id.startsWith('popper_first-docs-app-')));
  assert.ok(second.every((id) => id.startsWith('popper_second-docs-app-')));
  assert.equal(
    first.some((id) => second.includes(id)),
    false,
  );
  assert.deepEqual(first, await popupIds({ prefix: 'first-docs-app' }));
});

test('keeps IDs stable when the adapter dependency is loaded through CommonJS', async () => {
  const require = createRequire(import.meta.resolve('@shikijs/vitepress-twoslash/client'));
  const { default: plugin } = require('floating-vue');
  const options = { plugin, theme: 'dropdown' };
  assert.deepEqual(await popupIds(options), await popupIds(options));
});
