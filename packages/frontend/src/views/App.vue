<script setup lang="ts">
import Button from "primevue/button";
import type {
  ExtractionRule,
  Profile,
  ReplaceTarget,
  SequenceStep,
  TestRunResult,
} from "shared";
import { computed, onMounted, ref } from "vue";

import Switch from "@/components/Switch.vue";
import { useSDK } from "@/plugins/sdk";

/**
 * v0 config page: one profile with one login step, one extraction rule and one
 * replacement. The data model already allows several of each; richer editing
 * (the "Edit request" and "Add rule" sub-screens from the mockup) comes next.
 */
const sdk = useSDK();

const profileId = ref("default");
const hostsText = ref("api.shop.test");
const step = ref<SequenceStep>({
  id: "s1",
  name: "Log in",
  host: "api.shop.test",
  port: 443,
  tls: true,
  raw: 'POST /auth/login HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"email":"alex.martin@shop.test","password":"demo-pass"}',
});
const rule = ref<ExtractionRule>({
  id: "r1",
  name: "ACCESS_TOKEN",
  method: "json",
  pattern: "$.data.accessToken",
  from: "body",
});
const target = ref<ReplaceTarget>({
  location: "header",
  name: "Authorization",
  format: "Bearer {{ACCESS_TOKEN}}",
});

const reveal = ref(false);
const busy = ref(false);
const detecting = ref(false);
const result = ref<TestRunResult | undefined>(undefined);

const methodOptions = [
  { id: "regex", label: "Regex" },
  { id: "json", label: "JSON path" },
  { id: "header", label: "Header" },
] as const;
const locationOptions = [
  { id: "header", label: "Header" },
  { id: "body", label: "Body" },
  { id: "query", label: "Query" },
] as const;
const revealOptions = [
  { id: false, label: "Hidden" },
  { id: true, label: "Shown" },
] as const;

const hosts = computed(() =>
  hostsText.value
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== ""),
);

function current(): Profile {
  return {
    id: profileId.value,
    name: "Default",
    hosts: hosts.value,
    sequence: [step.value],
    rules: [rule.value],
    replace: [target.value],
    refresh: { mode: "missing" },
  };
}

onMounted(async () => {
  const config = await sdk.backend.getConfig();
  const p = config.profiles[0];
  if (!p) return;
  profileId.value = p.id;
  hostsText.value = p.hosts.join(", ");
  if (p.sequence[0]) step.value = p.sequence[0];
  if (p.rules[0]) rule.value = p.rules[0];
  if (p.replace[0]) target.value = p.replace[0];
});

async function save() {
  await sdk.backend.saveConfig({ profiles: [current()] });
  sdk.window.showToast("Saved", { variant: "success" });
}

async function runTest() {
  busy.value = true;
  try {
    await sdk.backend.saveConfig({ profiles: [current()] });
    result.value = await sdk.backend.testRun(profileId.value, reveal.value);
  } catch (err) {
    sdk.window.showToast(`Test run failed: ${String(err)}`, {
      variant: "error",
    });
  } finally {
    busy.value = false;
  }
}

async function detect() {
  detecting.value = true;
  try {
    const flows = await sdk.backend.scanHistory(hosts.value);
    const best = flows[0];
    if (!best) {
      sdk.window.showToast("No auth flow found in the scope's history.", {
        variant: "warning",
      });
      return;
    }
    const p = best.profile;
    profileId.value = p.id;
    hostsText.value = p.hosts.join(", ");
    if (p.sequence[0]) step.value = p.sequence[0];
    if (p.rules[0]) rule.value = p.rules[0];
    if (p.replace[0]) target.value = p.replace[0];
    const more =
      flows.length > 1
        ? ` (+${flows.length - 1} more candidate${flows.length > 2 ? "s" : ""})`
        : "";
    sdk.window.showToast(`${best.reason}${more} — review and Save.`, {
      variant: "success",
    });
  } catch (err) {
    sdk.window.showToast(`Detect failed: ${String(err)}`, { variant: "error" });
  } finally {
    detecting.value = false;
  }
}
</script>

<template>
  <div class="flex h-full flex-col text-fg-default">
    <!-- Header -->
    <header
      class="flex items-center gap-3 border-b border-line-subtle px-5 py-3"
    >
      <div class="flex flex-col">
        <span class="text-body font-bold">TokenSwap</span>
        <span class="text-caption text-fg-muted"
          >Obtain &amp; replace authentication tokens</span
        >
      </div>
    </header>

    <div class="flex min-h-0 flex-1">
      <!-- Settings panel -->
      <aside
        class="w-80 shrink-0 overflow-auto border-r border-line-subtle p-4"
      >
        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Scope
          </h2>
          <label for="ts-hosts" class="mb-1 block text-caption text-fg-muted"
            >Apply to hosts</label
          >
          <input
            id="ts-hosts"
            v-model="hostsText"
            type="text"
            class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1"
          />
          <Button
            label="Detect from history"
            icon="fas fa-wand-magic-sparkles"
            size="small"
            outlined
            class="mt-2 w-full"
            :loading="detecting"
            @click="detect"
          />
          <p class="mt-1 text-caption text-fg-muted">
            Scans the scope's history and fills the rules below for you to
            review.
          </p>
          <p
            class="mt-2 rounded border border-line-subtle bg-surface-subtle p-2 text-caption text-fg-muted"
          >
            Also map TokenSwap to these hosts in
            <strong>Settings → Upstream Plugins</strong>, or it never runs.
          </p>
        </section>

        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Login sequence
          </h2>
          <label for="ts-raw" class="mb-1 block text-caption text-fg-muted"
            >Request (raw — use <span v-pre>{{ VAR }}</span> for captured
            values)</label
          >
          <textarea
            id="ts-raw"
            v-model="step.raw"
            spellcheck="false"
            rows="7"
            class="w-full rounded border border-line-subtle bg-surface-subtle p-2 font-mono text-caption"
          ></textarea>
        </section>

        <section class="mb-6">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Extract
            </h2>
            <Switch
              v-model="rule.method"
              label="Extraction method"
              :options="methodOptions"
            />
          </div>
          <label for="ts-pattern" class="mb-1 block text-caption text-fg-muted"
            >Pattern</label
          >
          <input
            id="ts-pattern"
            v-model="rule.pattern"
            type="text"
            class="mb-2 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
          />
          <label for="ts-var" class="mb-1 block text-caption text-fg-muted"
            >Save as variable</label
          >
          <input
            id="ts-var"
            v-model="rule.name"
            type="text"
            class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
          />
        </section>

        <section class="mb-2">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Replace
            </h2>
            <Switch
              v-model="target.location"
              label="Replacement target"
              :options="locationOptions"
            />
          </div>
          <div class="flex gap-2">
            <input
              v-model="target.name"
              aria-label="Header or key name"
              type="text"
              class="w-2/5 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
            <input
              v-model="target.format"
              aria-label="Value format"
              type="text"
              class="w-3/5 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
          </div>
        </section>
      </aside>

      <!-- Test run -->
      <section class="flex min-w-0 flex-1 flex-col">
        <div
          class="flex items-center gap-3 border-b border-line-subtle px-5 py-3"
        >
          <span class="text-caption font-bold">Test run</span>
          <div class="flex-1"></div>
          <span class="text-caption text-fg-muted">Show tokens</span>
          <Switch
            v-model="reveal"
            label="Show tokens"
            :options="revealOptions"
          />
          <Button label="Run" size="small" :loading="busy" @click="runTest" />
        </div>

        <div class="min-h-0 flex-1 overflow-auto p-5">
          <p v-if="!result" class="text-caption text-fg-muted">
            Run the sequence to see which value is captured and where it is
            injected.
          </p>
          <template v-else>
            <p
              class="mb-4 inline-block rounded px-3 py-1 text-caption"
              :class="
                result.ok
                  ? 'bg-surface-selected text-fg-secondary'
                  : 'bg-surface-subtle text-fg-muted'
              "
            >
              {{ result.message }}
            </p>

            <div
              v-if="result.variables.length > 0"
              class="mb-4 rounded border border-line-subtle"
            >
              <div
                class="border-b border-line-subtle px-3 py-2 text-caption font-bold"
              >
                Captured variables
              </div>
              <ul class="divide-y divide-line-subtle">
                <li
                  v-for="v in result.variables"
                  :key="v.name"
                  class="flex items-center gap-3 px-3 py-2"
                >
                  <span class="font-mono text-caption">{{ v.name }}</span>
                  <span
                    class="flex-1 truncate font-mono text-caption text-fg-muted"
                    >{{ v.value ?? v.masked }}</span
                  >
                </li>
              </ul>
            </div>

            <div class="rounded border border-line-subtle">
              <div
                class="border-b border-line-subtle px-3 py-2 text-caption font-bold"
              >
                Injected into request
              </div>
              <pre
                class="m-0 whitespace-pre-wrap break-words p-3 font-mono text-caption text-fg-muted"
                >{{ result.preview }}</pre>
            </div>
          </template>
        </div>

        <!-- Footer -->
        <footer
          class="flex items-center gap-3 border-t border-line-subtle px-5 py-3"
        >
          <span class="flex-1 text-caption text-fg-muted"
            >Tokens are secrets — check the preview before you share it.</span
          >
          <Button label="Save" size="small" @click="save" />
        </footer>
      </section>
    </div>
  </div>
</template>
