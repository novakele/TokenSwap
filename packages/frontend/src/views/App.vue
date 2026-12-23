<script setup lang="ts">
import Button from "primevue/button";
import {
  buildTokenRequest,
  coerceConfig,
  type Config,
  decodeToken,
  defaultGrant,
  type DetectedFlow,
  type ExtractionRule,
  extractToken,
  type InjectionEvent,
  looksRiskyRegex,
  MASK,
  type MatrixRow,
  parseConfig,
  parseResponse,
  type Profile,
  type ProfileRuntime,
  type ReplaceTarget,
  type SequenceStep,
  serializeConfig,
  shouldInvalidate,
  type TestRunResult,
} from "shared";
import { computed, onMounted, onUnmounted, ref } from "vue";

import Switch from "@/components/Switch.vue";
import { useSDK } from "@/plugins/sdk";

const sdk = useSDK();

const store = ref<Profile[]>([]);
const activeId = ref<string>("");
const candidates = ref<DetectedFlow[]>([]);
const reveal = ref(false);
const busy = ref(false);
const detecting = ref(false);
const discoverUrl = ref("");
const discovering = ref(false);
const result = ref<TestRunResult | undefined>(undefined);
const fileInput = ref<HTMLInputElement | undefined>(undefined);
const runtime = ref<Record<string, ProfileRuntime>>({});
const injectionLog = ref<InjectionEvent[]>([]);
const sampleResponse = ref("");

/** A Caido scope, normalised (branded ID → plain string) for our own use. */
interface CaidoScope {
  id: string;
  name: string;
  allowlist: string[];
  denylist: string[];
}
const caidoScopes = ref<CaidoScope[]>([]);
const currentScopeId = ref<string | undefined>(undefined);

const methodOptions = [
  { id: "regex", label: "Regex" },
  { id: "json", label: "JSON path" },
  { id: "header", label: "Header" },
  { id: "soap", label: "SOAP" },
] as const;
const fromOptions = [
  { id: "body", label: "Body" },
  { id: "headers", label: "Headers" },
] as const;
const locationOptions = [
  { id: "header", label: "Header" },
  { id: "body", label: "Body (JSON)" },
  { id: "form", label: "Form" },
  { id: "query", label: "Query" },
  { id: "wsse", label: "WS-Security" },
] as const;
const refreshOptions = [
  { id: "missing", label: "When missing" },
  { id: "interval", label: "On interval" },
] as const;
const onOffOptions = [
  { id: false, label: "Off" },
  { id: true, label: "On" },
] as const;
const revealOptions = [
  { id: false, label: "Hidden" },
  { id: true, label: "Shown" },
] as const;

const uid = (): string =>
  typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `id-${Date.now()}-${Math.random().toString(36).slice(2)}`;

const blankStep = (): SequenceStep => ({
  id: uid(),
  name: "Log in",
  host: "api.shop.test",
  port: 443,
  tls: true,
  raw: 'POST /auth/login HTTP/1.1\r\nHost: api.shop.test\r\nContent-Type: application/json\r\n\r\n{"email":"alex.martin@shop.test","password":"demo-pass"}',
});
const blankRule = (): ExtractionRule => ({
  id: uid(),
  name: "ACCESS_TOKEN",
  method: "json",
  pattern: "$.data.accessToken",
  from: "body",
});
const blankTarget = (): ReplaceTarget => ({
  location: "header",
  name: "Authorization",
  format: "Bearer {{ACCESS_TOKEN}}",
});
const blankProfile = (): Profile => ({
  id: uid(),
  name: "New profile",
  hosts: ["api.shop.test"],
  sequence: [blankStep()],
  rules: [blankRule()],
  replace: [blankTarget()],
  refresh: { mode: "missing", onUnauthorized: false },
});

/** Make a profile safe to edit: at least one of each, refresh fields present. */
function normalize(p: Profile): Profile {
  if (p.sequence.length === 0) p.sequence = [blankStep()];
  if (p.rules.length === 0) p.rules = [blankRule()];
  if (p.replace.length === 0) p.replace = [blankTarget()];
  if (typeof p.refresh.onUnauthorized !== "boolean") {
    p.refresh.onUnauthorized = false;
  }
  return p;
}

const active = computed(() => store.value.find((p) => p.id === activeId.value));

const hostsText = computed<string>({
  get: () => active.value?.hosts.join(", ") ?? "",
  set: (text) => {
    if (active.value) {
      active.value.hosts = text
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s !== "");
    }
  },
});

const onUnauthorized = computed<boolean>({
  get: () => active.value?.refresh.onUnauthorized ?? false,
  set: (v) => {
    if (active.value) active.value.refresh.onUnauthorized = v;
  },
});

const onAuthenticate = computed<boolean>({
  get: () => active.value?.refresh.onAuthenticate ?? false,
  set: (v) => {
    if (active.value) active.value.refresh.onAuthenticate = v;
  },
});

const proactiveJwt = computed<boolean>({
  get: () => active.value?.refresh.proactiveJwt ?? false,
  set: (v) => {
    if (active.value) active.value.refresh.proactiveJwt = v;
  },
});

// Browser-login (SAML / SSO / form) options: follow the redirect chain during
// the login, and replay the session cookies it establishes onto live traffic.
const followRedirects = computed<boolean>({
  get: () => active.value?.followRedirects ?? false,
  set: (v) => {
    if (active.value) active.value.followRedirects = v;
  },
});

const replaySessionCookies = computed<boolean>({
  get: () => active.value?.replaySessionCookies ?? false,
  set: (v) => {
    if (active.value) active.value.replaySessionCookies = v;
  },
});

// Health check: an optional request sent with the obtained token to prove the
// session actually works (a failure backs off like a failed login).
const healthCheckEnabled = computed<boolean>({
  get: () => active.value?.healthCheck !== undefined,
  set: (v) => {
    if (!active.value) return;
    if (v && active.value.healthCheck === undefined) {
      const host = active.value.hosts[0] ?? "api.shop.test";
      active.value.healthCheck = {
        request: {
          id: uid(),
          name: "Health check",
          host,
          port: 443,
          tls: true,
          raw: `GET /api/me HTTP/1.1\r\nHost: ${host}\r\n\r\n`,
        },
      };
    } else if (!v) {
      active.value.healthCheck = undefined;
    }
  },
});
const healthStatusText = computed<string>({
  get: () => (active.value?.healthCheck?.status ?? []).join(", "),
  set: (text) => {
    const hc = active.value?.healthCheck;
    if (!hc) return;
    const codes = text
      .split(",")
      .map((s) => parseInt(s.trim(), 10))
      .filter((n) => Number.isFinite(n));
    hc.status = codes.length > 0 ? codes : undefined;
  },
});
const healthBodyMatches = computed<string>({
  get: () => active.value?.healthCheck?.bodyMatches ?? "",
  set: (v) => {
    const hc = active.value?.healthCheck;
    if (hc) hc.bodyMatches = v === "" ? undefined : v;
  },
});
const healthBodyAbsent = computed<string>({
  get: () => active.value?.healthCheck?.bodyAbsent ?? "",
  set: (v) => {
    const hc = active.value?.healthCheck;
    if (hc) hc.bodyAbsent = v === "" ? undefined : v;
  },
});

/** Shown literally in the help text (kept out of the template so Vue does not
 * try to interpolate the braces). */
const varFilterExample = "{{AuthState|unhtml|url}}";

const statusCodesText = computed<string>({
  get: () => active.value?.refresh.statusCodes?.join(", ") ?? "",
  set: (text) => {
    if (!active.value) return;
    const codes = text
      .split(",")
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 100 && n <= 599);
    active.value.refresh.statusCodes =
      codes.length > 0 ? [...new Set(codes)] : undefined;
  },
});

const jwtSkew = computed<number>({
  get: () => active.value?.refresh.jwtSkewSeconds ?? 30,
  set: (v) => {
    if (!active.value) return;
    active.value.refresh.jwtSkewSeconds =
      typeof v === "number" && Number.isFinite(v) && v >= 0
        ? Math.floor(v)
        : undefined;
  },
});

/** Set or clear one side of the optional per-request filter. */
function setMatch(key: "methods" | "paths", list: string[]): void {
  if (!active.value) return;
  const m = { ...(active.value.match ?? {}) };
  if (list.length > 0) m[key] = [...new Set(list)];
  else delete m[key];
  active.value.match =
    (m.methods?.length ?? 0) > 0 || (m.paths?.length ?? 0) > 0 ? m : undefined;
}

const methodsText = computed<string>({
  get: () => active.value?.match?.methods?.join(", ") ?? "",
  set: (text) =>
    setMatch(
      "methods",
      text
        .split(",")
        .map((s) => s.trim().toUpperCase())
        .filter((s) => s !== ""),
    ),
});

const pathsText = computed<string>({
  get: () => active.value?.match?.paths?.join(", ") ?? "",
  set: (text) =>
    setMatch(
      "paths",
      text
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s !== ""),
    ),
});

/** Dry-run the extraction rules (and invalidWhen) against a pasted sample
 * response — entirely client-side, so it works without running the login. */
const sampleResults = computed<
  | {
      status: number;
      rows: { name: string; ok: boolean; shown: string }[];
      invalid?: boolean;
    }
  | undefined
>(() => {
  if (!active.value || sampleResponse.value.trim() === "") return undefined;
  let parsed;
  try {
    parsed = parseResponse(sampleResponse.value.replace(/\r?\n/g, "\r\n"));
  } catch {
    return undefined;
  }
  const rows = active.value.rules.map((r) => {
    const val = extractToken(r, parsed);
    const ok = val !== undefined && val !== "";
    return {
      name: r.name,
      ok,
      shown: ok ? (reveal.value ? (val ?? "") : MASK) : "(no match)",
    };
  });
  const iw = active.value.refresh.invalidWhen;
  const invalid =
    iw !== undefined && iw !== ""
      ? shouldInvalidate(active.value.refresh, {
          code: parsed.status,
          body: parsed.body,
        })
      : undefined;
  return { status: parsed.status, rows, invalid };
});

/** The display name for a profile id in the activity log. */
function profileName(id: string): string {
  return store.value.find((p) => p.id === id)?.name ?? "(removed)";
}

const activeRuntime = computed<ProfileRuntime | undefined>(() =>
  active.value ? runtime.value[active.value.id] : undefined,
);

/** A one-line summary of live injection for the active profile. */
const liveStatus = computed<{ ok: boolean; text: string } | undefined>(() => {
  const r = activeRuntime.value;
  if (!r) return undefined;
  const failing =
    r.failedAt !== undefined &&
    (r.obtainedAt === undefined || r.failedAt >= r.obtainedAt);
  if (failing) {
    return {
      ok: false,
      text: `last obtain failed — ${r.lastError ?? "unknown error"}`,
    };
  }
  if (r.obtainedAt !== undefined) {
    return {
      ok: true,
      text: `token obtained ${r.count} time${r.count === 1 ? "" : "s"} this session`,
    };
  }
  return undefined;
});

/** Other profiles whose scope also matches a host of the active one. */
const scopeOverlap = computed<string[]>(() => {
  if (!active.value) return [];
  const mine = new Set(
    active.value.hosts
      .map((h) => h.trim().toLowerCase())
      .filter((h) => h !== ""),
  );
  const names: string[] = [];
  for (const p of store.value) {
    if (p.id === active.value.id) continue;
    if (p.hosts.some((h) => mine.has(h.trim().toLowerCase())))
      names.push(p.name);
  }
  return names;
});

// --- Caido scope reuse -----------------------------------------------------
// A profile can draw its hosts from a Caido scope instead of typing them:
// either a specific named scope (`scopeId`) or whichever scope is currently
// selected in Caido (`scopeFollowCurrent`). The backend never sees scopes — we
// resolve the chosen scope's allow/deny lists into the profile's host lists
// here and push them like any other config change.

function loadCaidoScopes(): void {
  try {
    caidoScopes.value = sdk.scopes.getScopes().map((s) => ({
      id: String(s.id),
      name: s.name,
      allowlist: [...s.allowlist],
      denylist: [...s.denylist],
    }));
    const cur = sdk.scopes.getCurrentScope();
    currentScopeId.value = cur ? String(cur.id) : undefined;
  } catch {
    // Scopes API unavailable (older host): leave manual entry as the only mode.
    caidoScopes.value = [];
    currentScopeId.value = undefined;
  }
}

function dedupeHosts(list: string[]): string[] {
  return [...new Set(list.map((h) => h.trim()).filter((h) => h !== ""))];
}

/** The Caido scope a profile is linked to, if any and still present. */
function scopeFor(p: Profile): CaidoScope | undefined {
  if (p.scopeFollowCurrent === true)
    return caidoScopes.value.find((s) => s.id === currentScopeId.value);
  if (p.scopeId !== undefined)
    return caidoScopes.value.find((s) => s.id === p.scopeId);
  return undefined;
}

/** Copy a linked scope's allow/deny lists into the profile's host lists. If the
 * scope can't be resolved (deleted, or none selected) the hosts are left as
 * they were, so a transient gap never silently empties a profile's scope. */
function resolveScopeInto(p: Profile): void {
  if (p.scopeFollowCurrent !== true && p.scopeId === undefined) return;
  const s = scopeFor(p);
  if (s === undefined) return;
  p.hosts = dedupeHosts(s.allowlist);
  const deny = dedupeHosts(s.denylist);
  if (deny.length > 0) p.excludeHosts = deny;
  else delete p.excludeHosts;
}

function resolveLinkedScopes(): void {
  for (const p of store.value) resolveScopeInto(p);
}

const scopeIsLinked = computed<boolean>(
  () =>
    active.value?.scopeFollowCurrent === true ||
    active.value?.scopeId !== undefined,
);

/** Selector value: "manual", "current", or a scope id. */
const scopeMode = computed<string>({
  get: () => {
    const p = active.value;
    if (!p) return "manual";
    if (p.scopeFollowCurrent === true) return "current";
    if (p.scopeId !== undefined)
      return p.scopeId === currentScopeId.value ? "current" : p.scopeId;
    return "manual";
  },
  set: (mode) => {
    const p = active.value;
    if (!p) return;
    if (mode === "manual") {
      delete p.scopeFollowCurrent;
      delete p.scopeId;
    } else if (mode === "current") {
      p.scopeFollowCurrent = true;
      delete p.scopeId;
      resolveScopeInto(p);
    } else {
      p.scopeId = mode;
      delete p.scopeFollowCurrent;
      resolveScopeInto(p);
    }
    void persist();
  },
});

/** Caido's active scope, shown by its own name as the "follow current" entry. */
const activeScopeName = computed<string | undefined>(
  () => caidoScopes.value.find((s) => s.id === currentScopeId.value)?.name,
);

/** The other scopes, offered by name to pin to — the active one is left out
 *  because it is already the follow-current entry (so no name appears twice). */
const namedScopeOptions = computed<CaidoScope[]>(() =>
  caidoScopes.value.filter((s) => s.id !== currentScopeId.value),
);

/** Name of the scope the active profile is linked to (for the hint line). */
const linkedScopeName = computed<string | undefined>(() => {
  const p = active.value;
  if (!p) return undefined;
  const s = scopeFor(p);
  if (s !== undefined) return s.name;
  if (p.scopeFollowCurrent === true) return undefined; // no active scope
  return "(deleted scope)";
});

const excludeText = computed<string>(
  () => active.value?.excludeHosts?.join(", ") ?? "",
);

let runtimeTimer: number | undefined;
let scopeHandle: { stop: () => void } | undefined;
async function refreshRuntime(): Promise<void> {
  try {
    runtime.value = await sdk.backend.getRuntime();
    injectionLog.value = await sdk.backend.getInjectionLog();
  } catch {
    // Best-effort status line; ignore failures.
  }
}

function plainConfig(): Config {
  return JSON.parse(JSON.stringify({ profiles: store.value })) as Config;
}

async function persist(): Promise<void> {
  const config = plainConfig();
  await sdk.storage.set(config);
  await sdk.backend.saveConfig(config);
}

onMounted(async () => {
  let loaded: Config | undefined;
  try {
    loaded = coerceConfig(sdk.storage.get());
  } catch {
    loaded = undefined;
  }
  if (!loaded || loaded.profiles.length === 0) {
    // Fall back to whatever the backend holds, else a starter profile.
    const backend = await sdk.backend.getConfig();
    loaded =
      backend.profiles.length > 0 ? backend : { profiles: [blankProfile()] };
  }
  store.value = loaded.profiles.map(normalize);
  activeId.value = store.value[0]?.id ?? "";

  // Resolve any scope-linked profiles against Caido's current scopes before the
  // backend starts matching traffic, then keep them in sync as the user
  // switches scopes.
  loadCaidoScopes();
  resolveLinkedScopes();
  if (
    store.value.some(
      (p) => p.scopeFollowCurrent === true || p.scopeId !== undefined,
    )
  ) {
    await persist();
  } else {
    await sdk.backend.saveConfig(plainConfig());
  }
  try {
    scopeHandle = sdk.scopes.onCurrentScopeChange((event) => {
      currentScopeId.value =
        event.scopeId !== undefined ? String(event.scopeId) : undefined;
      loadCaidoScopes();
      resolveLinkedScopes();
      void persist();
    });
  } catch {
    // No scopes API: nothing to subscribe to.
  }

  await refreshRuntime();
  runtimeTimer = window.setInterval(() => void refreshRuntime(), 4000);
});

onUnmounted(() => {
  if (runtimeTimer !== undefined) window.clearInterval(runtimeTimer);
  scopeHandle?.stop();
});

async function save(): Promise<void> {
  await persist();
  sdk.window.showToast("Saved", { variant: "success" });
}

function addProfile(): void {
  const p = blankProfile();
  store.value.push(p);
  activeId.value = p.id;
}

function deleteProfile(): void {
  store.value = store.value.filter((p) => p.id !== activeId.value);
  if (store.value.length === 0) store.value = [blankProfile()];
  activeId.value = store.value[0]?.id ?? "";
}

function addStep(): void {
  active.value?.sequence.push(blankStep());
}
// Access check: replay one request under several identities to spot broken
// access control.
const matrixRaw = ref<string>(
  "GET /api/orders/1 HTTP/1.1\r\nHost: api.shop.test\r\n\r\n",
);
const matrixHost = ref<string>("api.shop.test");
const matrixPort = ref<number>(443);
const matrixTls = ref<boolean>(true);
const matrixSelected = ref<Record<string, boolean>>({});
const matrixUnauth = ref<boolean>(true);
const matrixRows = ref<MatrixRow[]>([]);
const matrixMessage = ref<string>("");
const matrixBusy = ref<boolean>(false);

async function runMatrix(): Promise<void> {
  const ids = store.value
    .filter((p) => matrixSelected.value[p.id] === true)
    .map((p) => p.id);
  if (ids.length === 0 && !matrixUnauth.value) {
    sdk.window.showToast("Pick at least one identity (or the baseline).", {
      variant: "warning",
    });
    return;
  }
  matrixBusy.value = true;
  try {
    const res = await sdk.backend.runAccessMatrix({
      raw: matrixRaw.value.replace(/\r?\n/g, "\r\n"),
      host: matrixHost.value.trim(),
      port: matrixPort.value,
      tls: matrixTls.value,
      profileIds: ids,
      includeUnauthenticated: matrixUnauth.value,
    });
    matrixRows.value = res.rows;
    matrixMessage.value = res.message;
  } catch (err) {
    matrixMessage.value = `Access check failed: ${String(err)}`;
    matrixRows.value = [];
  } finally {
    matrixBusy.value = false;
  }
}
// Token inspector (shown only when a captured value is revealed): decode a
// captured value beyond JWT and read its expiry, using the pure shared decoder.
function decodedTypeLabel(value: string): string {
  return decodeToken(value).label;
}
function decodedExpiry(value: string): string {
  const exp = decodeToken(value).expMs;
  if (exp === undefined) return "";
  const when = new Date(exp)
    .toISOString()
    .replace("T", " ")
    .replace(/\..+/, "");
  const mins = Math.round((exp - Date.now()) / 60000);
  if (exp <= Date.now()) return `${when} UTC (expired)`;
  if (mins < 120) return `${when} UTC (in ${String(mins)} min)`;
  return `${when} UTC`;
}
function decodedBody(value: string): string {
  const d = decodeToken(value);
  if (d.claims !== undefined) return JSON.stringify(d.claims, null, 2);
  return d.kind === "plain" ? "" : (d.text ?? "");
}
function matrixVerdictClass(v: string): string {
  if (v === "same") return "font-bold text-fg-danger";
  if (v === "denied") return "text-fg-secondary";
  if (v === "error") return "text-fg-subtle";
  return "text-fg-muted";
}

async function discoverOidc(): Promise<void> {
  if (!active.value || discoverUrl.value.trim() === "") return;
  discovering.value = true;
  try {
    const res = await sdk.backend.discover(discoverUrl.value.trim());
    const endpoint = res.doc?.tokenEndpoint;
    if (!res.ok || endpoint === undefined) {
      sdk.window.showToast(res.message, { variant: "warning" });
      return;
    }
    const grant = defaultGrant(res.doc!);
    const step = buildTokenRequest(endpoint, grant);
    if (step === undefined) {
      sdk.window.showToast(
        "The discovered token endpoint is not a usable URL.",
        {
          variant: "warning",
        },
      );
      return;
    }
    active.value.sequence.push({
      id: uid(),
      name: `Token (${grant})`,
      ...step,
    });
    sdk.window.showToast(
      `Added a ${grant} token step — fill the credentials, add an Extract rule, then Save.`,
      { variant: "success" },
    );
  } catch (err) {
    sdk.window.showToast(`Discovery failed: ${String(err)}`, {
      variant: "error",
    });
  } finally {
    discovering.value = false;
  }
}
function removeStep(i: number): void {
  active.value?.sequence.splice(i, 1);
}
function addRule(): void {
  active.value?.rules.push(blankRule());
}
function removeRule(i: number): void {
  active.value?.rules.splice(i, 1);
}
function addTarget(): void {
  active.value?.replace.push(blankTarget());
}
function removeTarget(i: number): void {
  active.value?.replace.splice(i, 1);
}
function addLiveCapture(): void {
  if (!active.value) return;
  if (active.value.liveCaptures === undefined) active.value.liveCaptures = [];
  active.value.liveCaptures.push({
    id: uid(),
    name: "CSRF",
    method: "regex",
    pattern: 'name="csrf_token" value="([^"]+)"',
    from: "body",
  });
}
function removeLiveCapture(i: number): void {
  if (!active.value?.liveCaptures) return;
  active.value.liveCaptures.splice(i, 1);
  if (active.value.liveCaptures.length === 0) {
    active.value.liveCaptures = undefined;
  }
}

async function runTest(): Promise<void> {
  if (!active.value) return;
  busy.value = true;
  try {
    await persist();
    result.value = await sdk.backend.testRun(active.value.id, reveal.value);
    await refreshRuntime();
  } catch (err) {
    sdk.window.showToast(`Test run failed: ${String(err)}`, {
      variant: "error",
    });
  } finally {
    busy.value = false;
  }
}

async function detect(): Promise<void> {
  if (!active.value) return;
  detecting.value = true;
  candidates.value = [];
  try {
    const flows = await sdk.backend.scanHistory(active.value.hosts);
    if (flows.length === 0) {
      sdk.window.showToast("No auth flow found in the scope's history.", {
        variant: "warning",
      });
      return;
    }
    candidates.value = flows;
  } catch (err) {
    sdk.window.showToast(`Detect failed: ${String(err)}`, { variant: "error" });
  } finally {
    detecting.value = false;
  }
}

function applyCandidate(flow: DetectedFlow): void {
  const profile = normalize(
    JSON.parse(JSON.stringify(flow.profile)) as Profile,
  );
  profile.id = uid(); // never collide with an existing profile
  store.value.push(profile);
  activeId.value = profile.id;
  candidates.value = [];
  sdk.window.showToast("Applied — review the fields, then Save.", {
    variant: "success",
  });
}

function exportProfiles(): void {
  const text = serializeConfig(plainConfig());
  // A data: link, not URL.createObjectURL — the compat lint rejects URL.
  const a = document.createElement("a");
  a.href = `data:application/json;charset=utf-8,${encodeURIComponent(text)}`;
  a.download = "tokenswap-profiles.json";
  a.click();
}

function triggerImport(): void {
  fileInput.value?.click();
}

async function onImportFile(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = ""; // allow re-importing the same file
  if (!file) return;
  try {
    const config = parseConfig(await file.text());
    if (config.profiles.length === 0) throw new Error("No profiles in file.");
    store.value = config.profiles.map(normalize);
    activeId.value = store.value[0]?.id ?? "";
    await persist();
    sdk.window.showToast(
      `Imported ${config.profiles.length} profile${config.profiles.length === 1 ? "" : "s"}.`,
      { variant: "success" },
    );
  } catch (err) {
    sdk.window.showToast(`Import failed: ${String(err)}`, { variant: "error" });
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
      <div class="flex-1"></div>
      <select
        v-model="activeId"
        aria-label="Profile"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
      >
        <option v-for="p in store" :key="p.id" :value="p.id">
          {{ p.name }}
        </option>
      </select>
      <Button
        label="New"
        icon="fas fa-plus"
        size="small"
        outlined
        @click="addProfile"
      />
      <Button
        label="Delete"
        icon="fas fa-trash"
        size="small"
        outlined
        severity="secondary"
        @click="deleteProfile"
      />
      <Button
        label="Import"
        icon="fas fa-upload"
        size="small"
        outlined
        @click="triggerImport"
      />
      <Button
        label="Export"
        icon="fas fa-download"
        size="small"
        outlined
        @click="exportProfiles"
      />
      <input
        ref="fileInput"
        type="file"
        accept="application/json"
        class="hidden"
        @change="onImportFile"
      />
    </header>

    <div v-if="active" class="flex min-h-0 flex-1">
      <!-- Settings panel -->
      <aside
        class="w-1/3 shrink-0 overflow-auto border-r border-line-subtle p-4"
      >
        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Profile
          </h2>
          <label for="ts-name" class="mb-1 block text-caption text-fg-muted"
            >Name</label
          >
          <input
            id="ts-name"
            v-model="active.name"
            type="text"
            class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1"
          />
        </section>

        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Scope
          </h2>
          <select
            v-if="caidoScopes.length > 0"
            id="ts-scope-src"
            v-model="scopeMode"
            class="mb-2 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1"
          >
            <option
              v-if="activeScopeName || active?.scopeFollowCurrent"
              value="current"
            >
              {{ activeScopeName ?? "(none selected)" }}
            </option>
            <option v-for="s in namedScopeOptions" :key="s.id" :value="s.id">
              {{ s.name }}
            </option>
            <option value="manual">Enter hosts manually</option>
          </select>
          <template v-if="scopeMode === 'manual'">
            <label for="ts-hosts" class="mb-1 block text-caption text-fg-muted"
              >Apply to hosts</label
            >
            <input
              id="ts-hosts"
              v-model="hostsText"
              type="text"
              class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1"
            />
          </template>
          <p v-if="excludeText !== ''" class="mt-1 text-caption text-fg-muted">
            Excluded: <span class="font-mono">{{ excludeText }}</span>
          </p>
          <p v-if="scopeIsLinked" class="mt-1 text-caption text-fg-subtle">
            <template v-if="active?.scopeFollowCurrent">
              <template v-if="linkedScopeName"
                >Following Caido's active scope
                <strong>{{ linkedScopeName }}</strong> — switches with
                it.</template
              >
              <template v-else
                >Following Caido's active scope — none is selected right now, so
                the last hosts are kept.</template
              >
            </template>
            <template v-else
              >Hosts come from the Caido scope
              <strong>{{ linkedScopeName }}</strong>. Edit them in Caido's Scope
              settings, or switch to manual.</template
            >
          </p>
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
            Scans the scope's history and proposes profiles for you to review.
          </p>
          <p
            v-if="activeRuntime?.seen"
            class="mt-2 flex items-center gap-2 rounded border border-line-subtle bg-surface-subtle p-2 text-caption text-fg-muted"
          >
            <span class="inline-block h-2 w-2 rounded-full bg-fill-success" />
            Receiving traffic — the host is mapped and requests are flowing.
          </p>
          <p
            v-else
            class="mt-2 rounded border border-line-subtle bg-surface-subtle p-2 text-caption text-fg-muted"
          >
            Not active yet. Map TokenSwap to these hosts in
            <strong>Settings → Upstream Plugins</strong> (it can't map itself),
            then send a request — this turns green. A
            <code>*.example.com</code> entry matches every subdomain.
          </p>
          <p
            v-if="scopeOverlap.length > 0"
            class="mt-2 rounded border border-line-subtle p-2 text-caption text-fg-secondary"
          >
            ⚠ Also matched by {{ scopeOverlap.join(", ") }}. Live injection uses
            the first profile in the list for a host, not the one selected here.
          </p>
        </section>

        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Scope filter
            <span class="font-regular normal-case text-fg-subtle"
              >(optional)</span
            >
          </h2>
          <label for="ts-methods" class="mb-1 block text-caption text-fg-muted"
            >Only these methods</label
          >
          <input
            id="ts-methods"
            v-model="methodsText"
            type="text"
            placeholder="any — e.g. GET, POST"
            class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
          />
          <label
            for="ts-paths"
            class="mb-1 mt-2 block text-caption text-fg-muted"
            >Only paths starting with</label
          >
          <input
            id="ts-paths"
            v-model="pathsText"
            type="text"
            placeholder="any — e.g. /api/, /v2/"
            class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
          />
          <p class="mt-1 text-caption text-fg-subtle">
            Narrows injection within the hosts above, so the token goes only
            where it is needed. Leave blank to inject on every request.
          </p>
        </section>

        <section class="mb-6">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Login sequence
            </h2>
            <button class="text-caption text-fg-secondary" @click="addStep">
              + Add step
            </button>
          </div>
          <div class="mb-2 flex items-center gap-2">
            <input
              v-model="discoverUrl"
              aria-label="OIDC issuer or discovery URL"
              type="text"
              placeholder="OIDC/OAuth2 issuer or .well-known URL, e.g. https://sso.shop.test/realm"
              class="flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
              @keyup.enter="discoverOidc"
            />
            <button
              class="text-caption text-fg-secondary"
              :disabled="discovering"
              @click="discoverOidc"
            >
              {{ discovering ? "Discovering…" : "Discover (OIDC)" }}
            </button>
          </div>
          <p class="mb-3 text-caption text-fg-muted">
            Fetches the server's <code>.well-known</code> metadata and adds a
            token-endpoint login step for you to fill in.
          </p>
          <div
            v-for="(s, i) in active.sequence"
            :key="s.id"
            class="mb-3 rounded border border-line-subtle p-2"
          >
            <div class="mb-1 flex items-center gap-2">
              <input
                v-model="s.name"
                aria-label="Step name"
                type="text"
                class="flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
              />
              <span class="text-caption text-fg-muted">#{{ i }}</span>
              <button
                v-if="active.sequence.length > 1"
                class="text-caption text-fg-muted"
                :aria-label="`Remove step ${i}`"
                @click="removeStep(i)"
              >
                ✕
              </button>
            </div>
            <div class="mb-2 flex items-center gap-2">
              <input
                v-model="s.host"
                aria-label="Host"
                placeholder="host"
                type="text"
                class="min-w-0 flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
              <input
                v-model.number="s.port"
                aria-label="Port"
                type="number"
                min="1"
                class="w-16 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
              />
              <label class="flex items-center gap-1 text-caption text-fg-muted">
                <input v-model="s.tls" type="checkbox" aria-label="TLS" />
                TLS
              </label>
            </div>
            <label class="mb-1 block text-caption text-fg-muted"
              >Request (raw — use <span v-pre>{{ VAR }}</span> for captured
              values)</label
            >
            <textarea
              v-model="s.raw"
              spellcheck="false"
              rows="12"
              class="w-full resize-y rounded border border-line-subtle bg-surface-subtle p-2 font-mono text-caption leading-relaxed"
            ></textarea>
          </div>
        </section>

        <section class="mb-6">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Extract
            </h2>
            <button class="text-caption text-fg-secondary" @click="addRule">
              + Add rule
            </button>
          </div>
          <div
            v-for="(r, i) in active.rules"
            :key="r.id"
            class="mb-3 rounded border border-line-subtle p-2"
          >
            <div class="mb-2 flex items-center justify-between gap-2">
              <Switch
                v-model="r.method"
                label="Extraction method"
                :options="methodOptions"
              />
              <button
                v-if="active.rules.length > 1"
                class="text-caption text-fg-muted"
                :aria-label="`Remove rule ${i}`"
                @click="removeRule(i)"
              >
                ✕
              </button>
            </div>
            <input
              v-model="r.pattern"
              aria-label="Pattern"
              placeholder="Pattern"
              type="text"
              class="mb-2 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
            <p
              v-if="r.method === 'regex' && looksRiskyRegex(r.pattern)"
              class="mb-2 text-caption text-fg-danger"
            >
              This pattern nests quantifiers (e.g. <code>(a+)+</code>) and can
              be very slow on some inputs. Consider a simpler, anchored pattern.
            </p>
            <p
              v-if="r.method === 'soap'"
              class="mb-2 text-caption text-fg-muted"
            >
              Reads the trimmed text of the SOAP element with this local-name
              (namespace ignored), e.g. <code>BinarySecurityToken</code> or
              <code>Assertion</code>. A SOAP Fault yields no token.
            </p>
            <div
              v-if="r.method === 'regex'"
              class="mb-2 flex items-center justify-between"
            >
              <span class="text-caption text-fg-muted">Read from</span>
              <Switch
                v-model="r.from"
                label="Read from"
                :options="fromOptions"
              />
            </div>
            <div class="flex items-center gap-2">
              <input
                v-model="r.name"
                aria-label="Save as variable"
                placeholder="VARIABLE"
                type="text"
                class="flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
              <label
                v-if="active.sequence.length > 1"
                class="flex items-center gap-1 text-caption text-fg-muted"
              >
                from step
                <input
                  v-model.number="r.step"
                  type="number"
                  min="0"
                  :max="active.sequence.length - 1"
                  class="w-14 rounded border border-line-subtle bg-surface-subtle px-1 py-1 text-caption"
                />
              </label>
            </div>
          </div>
        </section>

        <section class="mb-6">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Replace
            </h2>
            <button class="text-caption text-fg-secondary" @click="addTarget">
              + Add
            </button>
          </div>
          <div
            v-for="(t, i) in active.replace"
            :key="i"
            class="mb-3 rounded border border-line-subtle p-2"
          >
            <div class="mb-2 flex items-center justify-between gap-2">
              <Switch
                v-model="t.location"
                label="Replacement target"
                :options="locationOptions"
              />
              <button
                class="text-caption text-fg-muted"
                :aria-label="`Remove replacement ${i}`"
                @click="removeTarget(i)"
              >
                ✕
              </button>
            </div>
            <div class="flex gap-2">
              <input
                v-model="t.name"
                aria-label="Header, key or field name"
                placeholder="Name"
                type="text"
                class="w-2/5 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
              <input
                v-model="t.format"
                aria-label="Value format"
                placeholder="Bearer {{VAR}}"
                type="text"
                class="w-3/5 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
            </div>
            <p
              v-if="t.location === 'wsse'"
              class="mt-2 text-caption text-fg-muted"
            >
              Injects into a <code>wsse:Security</code> header of the request's
              SOAP envelope (created if absent; SOAP 1.1 and 1.2). Name is the
              token element, default <code>BinarySecurityToken</code>; value is
              the token, e.g. <code v-pre>{{ TOKEN }}</code>.
            </p>
            <label
              v-if="
                t.location === 'header' && t.name.toLowerCase() === 'cookie'
              "
              class="mt-2 flex items-center gap-2 text-caption text-fg-muted"
            >
              <input
                v-model="t.merge"
                type="checkbox"
                aria-label="Merge into the existing Cookie header"
              />
              Merge into the existing Cookie header (keep the request's other
              cookies)
            </label>
          </div>
        </section>

        <section class="mb-6">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Live values
            </h2>
            <button
              class="text-caption text-fg-secondary"
              @click="addLiveCapture"
            >
              + Add
            </button>
          </div>
          <p class="mb-2 text-caption text-fg-muted">
            Scrape a value from live responses (not the login) and inject the
            freshest one into later requests — a per-page CSRF token or nonce
            the app re-issues on each page. Reference it in a Replace target as
            <span v-pre>{{ VARIABLE }}</span>.
          </p>
          <div
            v-for="(r, i) in active.liveCaptures ?? []"
            :key="r.id"
            class="mb-3 rounded border border-line-subtle p-2"
          >
            <div class="mb-2 flex items-center justify-between gap-2">
              <Switch
                v-model="r.method"
                label="Capture method"
                :options="methodOptions"
              />
              <button
                class="text-caption text-fg-muted"
                :aria-label="`Remove live value ${i}`"
                @click="removeLiveCapture(i)"
              >
                ✕
              </button>
            </div>
            <input
              v-model="r.pattern"
              aria-label="Live value pattern"
              placeholder="Pattern"
              type="text"
              class="mb-2 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
            <div
              v-if="r.method === 'regex'"
              class="mb-2 flex items-center justify-between"
            >
              <span class="text-caption text-fg-muted">Read from</span>
              <Switch
                v-model="r.from"
                label="Read from"
                :options="fromOptions"
              />
            </div>
            <input
              v-model="r.name"
              aria-label="Save as variable"
              placeholder="VARIABLE"
              type="text"
              class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
          </div>
        </section>

        <section class="mb-6">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Browser login (SAML / SSO)
          </h2>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted"
              >Follow redirects during login</span
            >
            <Switch
              v-model="followRedirects"
              label="Follow redirects during login"
              :options="onOffOptions"
            />
          </div>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted"
              >Replay session cookies</span
            >
            <Switch
              v-model="replaySessionCookies"
              label="Replay session cookies"
              :options="onOffOptions"
            />
          </div>
          <p class="text-caption text-fg-muted">
            For a login that redirects through an identity provider and keeps
            the session in cookies (SAML/SSO, many form logins). TokenSwap
            follows the login's redirects, then replays the cookies it collected
            onto matching traffic. Chain a dynamic field with a filter, e.g.
            <code class="rounded bg-surface-subtle px-1 font-mono">{{
              varFilterExample
            }}</code>, so a value like SAML's AuthState is decoded and encoded
            for the form.
          </p>
        </section>

        <section class="mb-2">
          <h2 class="mb-2 text-caption font-bold uppercase text-fg-muted">
            Refresh
          </h2>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted">Obtain a token</span>
            <Switch
              v-model="active.refresh.mode"
              label="Refresh policy"
              :options="refreshOptions"
            />
          </div>
          <div
            v-if="active.refresh.mode === 'interval'"
            class="mb-2 flex items-center gap-2 text-caption text-fg-muted"
          >
            Re-obtain after
            <input
              v-model.number="active.refresh.minutes"
              type="number"
              min="1"
              placeholder="50"
              class="w-16 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
            />
            minutes
          </div>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted">Re-obtain on 401/403</span>
            <Switch
              v-model="onUnauthorized"
              label="Re-obtain on unauthorized"
              :options="onOffOptions"
            />
          </div>
          <label class="mb-2 block text-caption text-fg-muted">
            Also re-obtain on status codes
            <input
              v-model="statusCodesText"
              type="text"
              placeholder="e.g. 419, 440"
              aria-label="Re-obtain on status codes"
              class="mt-1 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
          </label>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted"
              >Re-obtain on WWW-Authenticate</span
            >
            <Switch
              v-model="onAuthenticate"
              label="Re-obtain on WWW-Authenticate"
              :options="onOffOptions"
            />
          </div>
          <div class="mb-2 flex items-center justify-between">
            <span class="text-caption text-fg-muted"
              >Refresh a JWT before it expires</span
            >
            <Switch
              v-model="proactiveJwt"
              label="Proactive JWT refresh"
              :options="onOffOptions"
            />
          </div>
          <div
            v-if="proactiveJwt"
            class="mb-2 flex items-center gap-2 text-caption text-fg-muted"
          >
            Re-obtain
            <input
              v-model.number="jwtSkew"
              type="number"
              min="0"
              placeholder="30"
              class="w-16 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
            />
            seconds before the token's <code>exp</code>
          </div>
          <label class="block text-caption text-fg-muted">
            Re-obtain when response body matches
            <input
              v-model="active.refresh.invalidWhen"
              type="text"
              placeholder="UNAUTHENTICATED"
              aria-label="Re-obtain when response body matches"
              class="mt-1 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
            />
          </label>
          <p class="mt-1 text-caption text-fg-subtle">
            A regex for APIs that soft-fail with a 200 (e.g. GraphQL).
          </p>
          <p
            v-if="looksRiskyRegex(active.refresh.invalidWhen ?? '')"
            class="mt-1 text-caption text-fg-danger"
          >
            This pattern nests quantifiers (e.g. <code>(a+)+</code>) and can be
            very slow on large responses. Consider a simpler, anchored pattern.
          </p>
        </section>

        <section class="mb-2">
          <div class="mb-2 flex items-center justify-between">
            <h2 class="text-caption font-bold uppercase text-fg-muted">
              Health check
            </h2>
            <Switch
              v-model="healthCheckEnabled"
              label="Enable health check"
              :options="onOffOptions"
            />
          </div>
          <p class="mb-2 text-caption text-fg-muted">
            After each login, send one request carrying the token and require a
            healthy response. If it fails, the login is treated as failed, so a
            token that does not actually work backs off instead of being
            trusted.
          </p>
          <div
            v-if="active.healthCheck"
            class="rounded border border-line-subtle p-2"
          >
            <div class="mb-2 flex items-center gap-2">
              <input
                v-model="active.healthCheck.request.host"
                aria-label="Health check host"
                placeholder="host"
                type="text"
                class="min-w-0 flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
              <input
                v-model.number="active.healthCheck.request.port"
                aria-label="Health check port"
                type="number"
                min="1"
                class="w-16 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
              />
              <label class="flex items-center gap-1 text-caption text-fg-muted">
                <input
                  v-model="active.healthCheck.request.tls"
                  type="checkbox"
                  aria-label="Health check TLS"
                />
                TLS
              </label>
            </div>
            <label class="mb-1 block text-caption text-fg-muted"
              >Request (raw — the Replace rules are applied to it)</label
            >
            <textarea
              v-model="active.healthCheck.request.raw"
              spellcheck="false"
              rows="6"
              class="w-full resize-y rounded border border-line-subtle bg-surface-subtle p-2 font-mono text-caption leading-relaxed"
            ></textarea>
            <label class="mt-2 block text-caption text-fg-muted">
              Healthy status codes (default: any 2xx)
              <input
                v-model="healthStatusText"
                type="text"
                placeholder="e.g. 200, 204"
                aria-label="Healthy status codes"
                class="mt-1 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
            </label>
            <label class="mt-2 block text-caption text-fg-muted">
              Body must match (optional regex)
              <input
                v-model="healthBodyMatches"
                type="text"
                placeholder="a marker that proves you are logged in"
                aria-label="Body must match"
                class="mt-1 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
            </label>
            <label class="mt-2 block text-caption text-fg-muted">
              Body must NOT match (optional regex)
              <input
                v-model="healthBodyAbsent"
                type="text"
                placeholder="a login-form marker that would mean logged out"
                aria-label="Body must not match"
                class="mt-1 w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              />
            </label>
          </div>
        </section>
      </aside>

      <!-- Main -->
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
          <!-- Live injection status -->
          <div
            v-if="liveStatus"
            class="mb-5 flex flex-wrap items-center gap-2 rounded border border-line-subtle px-3 py-2 text-caption"
          >
            <span
              class="inline-block h-2 w-2 rounded-full"
              :class="liveStatus.ok ? 'bg-fill-success' : 'bg-fill-danger'"
            ></span>
            <span class="font-bold">Live injection</span>
            <span class="text-fg-muted">{{ liveStatus.text }}</span>
            <span
              v-if="(activeRuntime?.injectedCount ?? 0) > 0"
              class="text-fg-muted"
              >· injected into {{ activeRuntime?.injectedCount }} request{{
                activeRuntime?.injectedCount === 1 ? "" : "s"
              }}</span
            >
          </div>

          <!-- Recent injections -->
          <div
            v-if="injectionLog.length > 0"
            class="mb-5 rounded border border-line-subtle"
          >
            <div
              class="border-b border-line-subtle px-3 py-2 text-caption font-bold"
            >
              Recent injections
              <span class="font-regular text-fg-muted"
                >— where a token was put in (values never shown)</span
              >
            </div>
            <ul class="max-h-40 divide-y divide-line-subtle overflow-auto">
              <li
                v-for="(e, i) in injectionLog"
                :key="i"
                class="flex items-center gap-3 px-3 py-1.5 font-mono text-caption"
              >
                <span class="w-14 shrink-0 text-fg-secondary">{{
                  e.method
                }}</span>
                <span class="flex-1 truncate text-fg-muted">{{ e.path }}</span>
                <span class="shrink-0 text-fg-subtle">{{
                  profileName(e.profileId)
                }}</span>
              </li>
            </ul>
          </div>

          <!-- Detected candidates -->
          <div
            v-if="candidates.length > 0"
            class="mb-5 rounded border border-line-subtle"
          >
            <div
              class="flex items-center gap-2 border-b border-line-subtle px-3 py-2 text-caption font-bold"
            >
              Detected auth flows
              <span class="text-fg-muted">— pick one to load</span>
              <div class="flex-1"></div>
              <button
                class="text-caption text-fg-muted"
                @click="candidates = []"
              >
                dismiss
              </button>
            </div>
            <ul class="divide-y divide-line-subtle">
              <li
                v-for="(flow, i) in candidates"
                :key="i"
                class="flex items-center gap-3 px-3 py-2"
              >
                <span
                  class="rounded px-2 py-0.5 text-caption"
                  :class="
                    flow.confidence === 'high'
                      ? 'bg-surface-selected text-fg-secondary'
                      : 'bg-surface-subtle text-fg-muted'
                  "
                  >{{ flow.confidence }}</span
                >
                <span class="flex-1 text-caption">{{ flow.reason }}</span>
                <Button
                  label="Apply"
                  size="small"
                  outlined
                  @click="applyCandidate(flow)"
                />
              </li>
            </ul>
          </div>

          <p
            v-if="!result && candidates.length === 0"
            class="text-caption text-fg-muted"
          >
            Run the sequence to see which value is captured and where it is
            injected.
          </p>

          <!-- Dry-run against a pasted sample response -->
          <details class="mb-5 rounded border border-line-subtle">
            <summary
              class="cursor-pointer px-3 py-2 text-caption font-bold text-fg-secondary"
            >
              Try rules against a sample response
            </summary>
            <div class="border-t border-line-subtle p-3">
              <textarea
                v-model="sampleResponse"
                rows="6"
                placeholder="Paste a raw HTTP response (status line, headers, body) to test your extraction rules and the invalidWhen regex — no login is sent."
                class="w-full resize-y rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
              ></textarea>
              <div v-if="sampleResults" class="mt-2">
                <ul class="rounded border border-line-subtle">
                  <li
                    v-for="row in sampleResults.rows"
                    :key="row.name"
                    class="flex items-center gap-3 border-b border-line-subtle px-3 py-1.5 last:border-b-0 font-mono text-caption"
                  >
                    <span
                      class="inline-block h-2 w-2 shrink-0 rounded-full"
                      :class="row.ok ? 'bg-fill-success' : 'bg-fill-danger'"
                    />
                    <span class="shrink-0">{{ row.name }}</span>
                    <span class="flex-1 truncate text-fg-muted">{{
                      row.shown
                    }}</span>
                  </li>
                </ul>
                <p
                  v-if="sampleResults.invalid !== undefined"
                  class="mt-2 text-caption"
                  :class="
                    sampleResults.invalid
                      ? 'text-fg-secondary'
                      : 'text-fg-muted'
                  "
                >
                  Refresh rules (status {{ sampleResults.status }}):
                  <template v-if="sampleResults.invalid"
                    >would drop the token and re-obtain.</template
                  >
                  <template v-else>would keep the token.</template>
                </p>
              </div>
            </div>
          </details>

          <template v-if="result">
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

            <ul
              v-if="result.warnings.length > 0"
              class="mb-4 rounded border border-line-subtle p-2"
            >
              <li
                v-for="(w, i) in result.warnings"
                :key="i"
                class="text-caption text-fg-secondary"
              >
                ⚠ {{ w }}
              </li>
            </ul>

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
                  class="px-3 py-2"
                >
                  <div class="flex items-center gap-3">
                    <span class="font-mono text-caption">{{ v.name }}</span>
                    <span
                      class="flex-1 truncate font-mono text-caption text-fg-muted"
                      >{{ v.value ?? v.masked }}</span
                    >
                    <span
                      v-if="v.value"
                      class="shrink-0 text-caption text-fg-subtle"
                      >{{ decodedTypeLabel(v.value) }}</span
                    >
                  </div>
                  <div
                    v-if="v.value && decodedExpiry(v.value)"
                    class="mt-1 text-caption text-fg-secondary"
                  >
                    expires {{ decodedExpiry(v.value) }}
                  </div>
                  <details v-if="v.value && decodedBody(v.value)" class="mt-1">
                    <summary class="cursor-pointer text-caption text-fg-muted">
                      Decoded
                    </summary>
                    <pre
                      class="m-0 mt-1 whitespace-pre-wrap break-words rounded bg-surface-subtle p-2 font-mono text-caption text-fg-muted"
                      >{{ decodedBody(v.value) }}</pre>
                  </details>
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

          <!-- Access check: replay one request under several identities -->
          <details class="mt-6 rounded border border-line-subtle">
            <summary class="cursor-pointer px-3 py-2 text-caption font-bold">
              Access check
              <span class="font-regular text-fg-muted"
                >— replay one request as each identity to spot broken access
                control</span
              >
            </summary>
            <div class="border-t border-line-subtle p-3">
              <div class="mb-2 flex items-center gap-2">
                <input
                  v-model="matrixHost"
                  aria-label="Access check host"
                  placeholder="host"
                  type="text"
                  class="min-w-0 flex-1 rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
                />
                <input
                  v-model.number="matrixPort"
                  aria-label="Access check port"
                  type="number"
                  min="1"
                  class="w-16 rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
                />
                <label
                  class="flex items-center gap-1 text-caption text-fg-muted"
                >
                  <input
                    v-model="matrixTls"
                    type="checkbox"
                    aria-label="Access check TLS"
                  />
                  TLS
                </label>
              </div>
              <label class="mb-1 block text-caption text-fg-muted"
                >Request (raw — sent as each identity, with that profile's token
                injected)</label
              >
              <textarea
                v-model="matrixRaw"
                spellcheck="false"
                rows="6"
                class="mb-2 w-full resize-y rounded border border-line-subtle bg-surface-subtle p-2 font-mono text-caption leading-relaxed"
              ></textarea>
              <div class="mb-2">
                <span class="mb-1 block text-caption text-fg-muted"
                  >Identities</span
                >
                <label
                  v-for="p in store"
                  :key="p.id"
                  class="mr-3 inline-flex items-center gap-1 text-caption text-fg-muted"
                >
                  <input
                    v-model="matrixSelected[p.id]"
                    type="checkbox"
                    :aria-label="`Test as ${p.name}`"
                  />
                  {{ p.name }}
                </label>
                <label
                  class="mr-3 inline-flex items-center gap-1 text-caption text-fg-muted"
                >
                  <input
                    v-model="matrixUnauth"
                    type="checkbox"
                    aria-label="Include unauthenticated baseline"
                  />
                  Unauthenticated
                </label>
              </div>
              <Button
                label="Run access check"
                size="small"
                :loading="matrixBusy"
                @click="runMatrix"
              />
              <p v-if="matrixMessage" class="mt-2 text-caption text-fg-muted">
                {{ matrixMessage }}
              </p>
              <table
                v-if="matrixRows.length > 0"
                class="mt-2 w-full text-caption"
              >
                <thead>
                  <tr class="text-left text-fg-muted">
                    <th class="py-1 pr-2 font-regular">Identity</th>
                    <th class="py-1 pr-2 font-regular">Status</th>
                    <th class="py-1 pr-2 font-regular">Length</th>
                    <th class="py-1 font-regular">Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="(row, i) in matrixRows"
                    :key="i"
                    class="border-t border-line-subtle"
                  >
                    <td class="py-1 pr-2">{{ row.label }}</td>
                    <td class="py-1 pr-2 font-mono">{{ row.status || "—" }}</td>
                    <td class="py-1 pr-2 font-mono">{{ row.length }}</td>
                    <td class="py-1">
                      <span :class="matrixVerdictClass(row.verdict)">{{
                        row.verdict
                      }}</span>
                      <span class="text-fg-subtle"> · {{ row.note }}</span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>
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
