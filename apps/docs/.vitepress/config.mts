import { rendererFloatingVue, transformerTwoslash } from '@shikijs/vitepress-twoslash';
import { createHighlighter } from 'shiki';
import { defineConfig } from 'vitepress';

import typedocSidebar from '../api/typedoc-sidebar.json';

// The Twoslash adapter requires a Shiki 4 context for its transformer hooks.
const themes = { light: 'github-light-high-contrast', dark: 'github-dark-high-contrast' } as const;
const twoslashHighlighter = await createHighlighter({
  themes: Object.values(themes),
  langs: ['ts', 'tsx', 'js', 'jsx', 'json', 'vue'],
});
const floatingRenderer = rendererFloatingVue();
const twoslash = transformerTwoslash({
  renderer: {
    ...floatingRenderer,
    nodeStaticInfo(info, token) {
      const menu = floatingRenderer.nodeStaticInfo.call(this, info, token);
      if (menu.type !== 'element' || menu.tagName !== 'v-menu') return menu;
      const trigger = menu.children?.[0];
      if (trigger?.type !== 'element' || !menu.children) {
        throw new Error('Expected a Twoslash hover trigger');
      }
      Object.assign(trigger.properties, {
        tabIndex: 0,
        // Touch release can synthesize focus after FloatingVue dismisses the hint.
        '@focus': "$event.target.matches(':focus-visible') && show()",
        '@blur': 'hide()',
        '@keydown.esc.stop': 'hide()',
      });
      menu.children[0] = {
        type: 'element',
        tagName: 'template',
        properties: { 'v-slot:default': '{ show, hide }' },
        content: { type: 'root', children: [trigger] },
        children: [],
      };
      return menu;
    },
  },
  twoslashOptions: { compilerOptions: { lib: ['ES2022', 'DOM'], types: ['node'] } },
});

export default defineConfig({
  title: 'PQC SDK',
  description: 'Post-quantum cryptography for JS/TS in 30 minutes',
  lang: 'en',
  // The site is published on GitHub Pages under /pqc-sdk/ (see .github/workflows/docs.yml).
  base: '/pqc-sdk/',
  ignoreDeadLinks: true,
  markdown: {
    theme: themes,
    config(md) {
      const highlight = md.options.highlight;
      if (!highlight) throw new Error('VitePress did not initialize code highlighting');

      md.options.highlight = (code, lang, attrs) => {
        if (!/\btwoslash\b/.test(attrs)) return highlight(code, lang, attrs);
        return twoslashHighlighter.codeToHtml(code.trimEnd(), {
          lang,
          themes,
          defaultColor: false,
          meta: { __raw: attrs },
          transformers: [
            {
              pre(node) {
                this.addClassToHast(node, 'vp-code');
              },
            },
            twoslash,
          ],
        });
      };
    },
  },
  themeConfig: {
    nav: [
      { text: 'Guide', link: '/guide/quickstart' },
      { text: 'API', link: '/api/' },
      { text: 'Compatibility', link: '/compatibility' },
      { text: 'Compliance', link: '/compliance/' },
    ],
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'Quickstart (5 minutes)', link: '/guide/quickstart' },
          { text: 'Why PQC now?', link: '/guide/why-pqc' },
        ],
      },
      {
        text: 'Use-case guides',
        items: [
          { text: 'Hybrid KEM+AES encryption, explained', link: '/guide/hybrid-encryption' },
          { text: 'Encrypting files', link: '/guide/encrypt-files' },
          { text: 'Streaming large files', link: '/guide/streaming-encryption' },
          { text: 'Signing JWTs with ML-DSA', link: '/guide/sign-jwt' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Runtime compatibility', link: '/compatibility' },
          {
            text: 'Compliance self-assessment',
            link: '/compliance/',
            items: [
              { text: 'FIPS 203 (ML-KEM)', link: '/compliance/fips-203' },
              { text: 'FIPS 204 (ML-DSA)', link: '/compliance/fips-204' },
              { text: 'FIPS 205 (SLH-DSA)', link: '/compliance/fips-205' },
              { text: 'CNSA 2.0 (cnsa2 profile)', link: '/compliance/cnsa-2.0' },
            ],
          },
          { text: '@pqc-sdk/core API', link: '/api/', items: typedocSidebar },
        ],
      },
    ],
  },
});
