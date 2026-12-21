import { defineConfig } from "@caido-community/dev";
import tailwindcss from "@tailwindcss/vite";
import vue from "@vitejs/plugin-vue";
import path from "path";

export default defineConfig({
  id: "tokenswap",
  name: "TokenSwap",
  description:
    "Obtain and replace authentication tokens: run a login sequence, capture a token, and inject it into matching requests. A Caido port of ATOR.",
  version: "0.2.2",
  author: {
    name: "novakele",
    email: "novakele@pm.me",
    url: "https://github.com/novakele/TokenSwap",
  },
  plugins: [
    {
      kind: "backend",
      id: "backend",
      root: "packages/backend",
    },
    {
      kind: "frontend",
      id: "frontend",
      root: "packages/frontend",
      backend: {
        id: "backend",
      },
      vite: {
        plugins: [vue(), tailwindcss()],
        build: {
          rollupOptions: {
            external: ["@caido/frontend-sdk", "vue"],
          },
        },
        resolve: {
          alias: [
            {
              find: "@",
              replacement: path.resolve(__dirname, "packages/frontend/src"),
            },
          ],
        },
      },
    },
  ],
});
