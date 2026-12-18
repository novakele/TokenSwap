import { Classic } from "@caido/primevue";
import PrimeVue from "primevue/config";
import { createApp } from "vue";

import { SDKPlugin } from "./plugins/sdk";
import "./styles/index.css";
import type { FrontendSDK } from "./types";
import App from "./views/App.vue";

export const init = (sdk: FrontendSDK) => {
  const app = createApp(App);
  app.use(SDKPlugin, sdk);
  app.use(PrimeVue, { unstyled: true, pt: Classic });

  const root = document.createElement("div");
  root.id = "plugin--tokenswap";
  Object.assign(root.style, { height: "100%", width: "100%" });
  app.mount(root);

  sdk.navigation.addPage("/tokenswap", { body: root });
  sdk.sidebar.registerItem("TokenSwap", "/tokenswap", {
    icon: "fas fa-arrow-right-arrow-left",
  });
};
