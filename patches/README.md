# TypeDoc glob traversal compatibility

`typedoc@0.28.20.patch` lets the pinned documentation generator use minimatch
11.0.9, which fixes [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249).
TypeDoc currently declares minimatch 10.x and calls `Minimatch.matchOne`, which
minimatch 11 no longer exposes. An override alone breaks entry point discovery.

The patch changes only directory traversal to use the public partial-match API.
A separate matcher with `flipNegate` preserves traversal independently of final
file negation; the original matcher still controls which files are included.
No upstream copyright or license files are changed.

The exact TypeDoc version, scoped minimatch override and `patchedDependencies`
entry in `pnpm-workspace.yaml` belong together. pnpm verifies the patch hash
through the lockfile; patch failures must remain installation failures.

`pnpm --filter @pqc-sdk/docs test` covers recursive and exact entry points,
brace expansion, excluded paths, hidden directories and dependency directories.
Run it with the docs build on supported Node runtimes when changing this patch.

Remove the patch, its registration and the scoped override together when an
upstream TypeDoc version supports a patched minimatch. Then refresh the TypeDoc
pin and lockfile and repeat the discovery tests and full documentation build.

## FloatingVue tooltip IDs during hydration

`floating-vue@5.4.0.patch` uses Vue's `useId()` during component data initialization to generate
unique popup IDs that remain stable between server rendering and hydration.
The unpatched component generates different random IDs in each environment;
its server-rendered query popup retains an ID that no longer matches the
hydrated trigger's `aria-describedby`. Explicit `ariaId` values retain priority.

The patch covers both ESM and CommonJS/UMD distributions. It is scoped to the
private docs graph, whose direct Vue dependency requires 3.5.46 or newer in
the Vue 3 series; `useId()` requires Vue 3.5. No upstream license or copyright
files are changed. pnpm verifies the registered patch hash during installation.

`pnpm --filter @pqc-sdk/docs test` checks repeatable SSR IDs, multiple popups,
explicit IDs, application prefixes and request isolation. Also build docs on
Node 20/24 and verify actual hydrated query/hover references through navigation,
scrolling and history at mobile/tablet/desktop widths in both themes.

Remove the patch and its registration together when the selected upstream
FloatingVue version generates stable IDs and passes those regression checks.

### VitePress 1.6.4

The default sidebar nests a focusable caret inside a group with a button role.
The patch gives each collapsible group one native disclosure button with its
expanded state. Linked headings keep a separate disclosure button. Remove the
patch when upstream provides equivalent keyboard and accessibility behavior.
