<script setup lang="ts" generic="T extends string | boolean">
/** A row of buttons where exactly one is chosen. Copied from BetterScreenshot. */
const {
  label,
  options,
  wide = false,
  testid = undefined,
} = defineProps<{
  label: string;
  options: readonly { id: T; label: string; disabled?: boolean }[];
  /** The buttons share the whole width. */
  wide?: boolean;
  testid?: string;
}>();
const model = defineModel<T>({ required: true });
</script>

<template>
  <div
    class="flex p-0.5 rounded bg-surface-subtle"
    :class="{ 'w-full': wide }"
    role="group"
    :aria-label="label"
    :data-testid="testid"
  >
    <button
      v-for="option in options"
      :key="String(option.id)"
      type="button"
      class="px-2 py-0.5 rounded cursor-pointer disabled:opacity-50 disabled:cursor-default"
      :class="[
        model === option.id
          ? 'bg-surface-selected text-fg-secondary'
          : 'text-fg-muted hover:bg-surface-hover',
        { 'flex-1': wide },
      ]"
      :aria-pressed="model === option.id"
      :disabled="option.disabled === true"
      :data-testid="testid === undefined ? undefined : `${testid}-${option.id}`"
      @click="model = option.id"
    >
      {{ option.label }}
    </button>
  </div>
</template>
