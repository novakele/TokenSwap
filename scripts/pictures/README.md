# README pictures

Scripts that take TokenSwap's README images and GIFs from a real Caido, with
made-up data, and check them against the Caido store's limits.

`lib/` is copied from `caido-plugin-design/tools/readme-media` — fix bugs there
first, then copy the files back here. It is a separate package (its own
`node_modules`), outside the plugin build.

## Still to do (first release)

- `prepare.mjs`: fill a fresh test Caido with the demo requests the README shows
  (an OAuth2 token endpoint, a login that sets a session cookie, a refresh call),
  using only made-up hosts and values.
- `pictures.mjs`: drive Caido to take each numbered still and GIF.
- Run `node lib/check.mjs ../../README.md` to check Caido's limits (each image
  ≤ 100 KB as WebP, a GIF ≤ 40 million pixels, the README ≤ 2 MiB).

## Usage (once the scripts exist)

```bash
pnpm install
node prepare.mjs     # seed a throwaway Caido profile
node pictures.mjs    # take every picture, or name the steps
```
