<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { bytes, get, type RefDir } from './api'

const props = defineProps<{ prefix: string }>()
const list = ref<RefDir>(), error = ref(''), filter = ref('')
const shown = computed(() => list.value?.refs.filter(r => r.name.includes(filter.value)) ?? [])
watch(() => props.prefix, async p => {
  try { list.value = await get<RefDir>('/api/refs?prefix=' + encodeURIComponent(p)); error.value = '' } catch (e) { error.value = String(e) }
}, { immediate: true })
</script>

<template>
  <section>
    <div class="head"><h2>{{ prefix || 'The store' }}</h2><input v-model="filter" placeholder="Filter" aria-label="Filter"></div>
    <div v-if="error" class="error" role="alert">{{ error }}</div>
    <table><tbody>
      <tr v-for="d in list?.dirs" :key="d"><td><a :href="'#browse=' + encodeURIComponent((prefix ? prefix + '/' : '') + d)">{{ d }}/</a></td><td /></tr>
      <tr v-for="r in shown" :key="r.name"><td><a :href="`/api/objects/${r.id}/content`">{{ r.name.slice(prefix ? prefix.length + 1 : 0) }}</a></td><td class="num">{{ bytes(r.size) }}</td></tr>
    </tbody></table>
  </section>
</template>
