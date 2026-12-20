import js from '@eslint/js';
import prettier from 'eslint-config-prettier';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  {
    ignores: [
      '**/dist/**',
      '**/coverage/**',
      '**/node_modules/**',
      '.turbo/**',
      // Third-party source copied verbatim from @noble/post-quantum. Linting it to this
      // repo's rules would mean reformatting upstream code, which destroys the property
      // that makes vendoring reviewable: a small, readable diff against the original.
      // Local modifications are marked inline and tested separately. See
      // packages/core/src/vendor/ml-kem/NOTICE.md.
      // Only the copied files; tests written by this repo under __tests__/ stay linted.
      'packages/core/src/vendor/ml-kem/ml-kem.ts',
      'packages/core/src/vendor/ml-kem/_crystals.ts',
      'packages/core/src/vendor/ml-kem/utils.ts',
      'packages/core/src/vendor/ml-dsa/ml-dsa.ts',
      'packages/core/src/vendor/slh-dsa/slh-dsa.ts',
      'packages/core/src/vendor/slh-dsa/utils.ts',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  {
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
  },
  {
    // .mts/.cts included alongside plain JS: scripts/interop/generate-circl-vectors.mts
    // (and other scripts/ tooling) sit outside packages/core/tsconfig.json's `include`,
    // so typed linting has no project to resolve them against.
    files: ['**/*.{js,mjs,cjs,mts,cts}'],
    ...tseslint.configs.disableTypeChecked,
  },
  {
    // Root release/CI tooling runs on Node; linted by the gate via //#lint:scripts.
    files: ['scripts/**/*.mjs'],
    languageOptions: {
      globals: globals.node,
    },
  },
  prettier,
);
