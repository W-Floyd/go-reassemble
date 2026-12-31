<script setup lang="ts">
import { onBeforeUnmount, ref } from 'vue'
import { bytes, get, lasts, post, type Status } from './api'
import StripMap from './StripMap.vue'

const status = ref<Status>(), error = ref('')
async function refresh() {
  try { status.value = await get<Status>('/api/mount'); error.value = '' } catch (e) { error.value = String(e) }
}
async function pause() {
  try { await post(status.value!.paused ? '/api/mount/resume' : '/api/mount/pause'); await refresh() } catch (e) { error.value = String(e) }
}
void refresh()
const timer = setInterval(() => { if (!document.hidden) void refresh() }, 1500)
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <div v-if="error" class="error" role="alert">{{ error }}</div>
  <template v-if="status">
    <section>
      <div class="head"><h2>{{ status.paused ? 'Paused' : 'Storing files' }}</h2><button @click="pause">{{ status.paused ? 'Resume' : 'Pause' }}</button></div>
      <div class="stats">
        <div><b>{{ bytes(status.trash) }}</b><span>in trash</span></div>
        <div><b>{{ bytes(status.free) }}</b><span>free of {{ bytes(status.total) }}</span></div>
      </div>
    </section>
    <section v-for="t in status.tasks" :key="t.id">
      <div class="head"><h2>Working on</h2></div>
      <StripMap :row="t.id" />
      <div class="job"><b>{{ t.op }} {{ t.object }}</b><span>{{ bytes(t.done) }} of {{ bytes(t.total) }}</span><span>about {{ lasts(t.left) }} left · {{ lasts(t.seconds) }}</span></div>
    </section>
    <section>
      <div class="head"><h2>Files not stored yet</h2></div>
      <table><tbody><tr v-for="f in status.files" :key="f.name"><td>{{ f.name }}</td><td class="num">{{ bytes(f.size) }}</td><td class="num">{{ f.state }}</td></tr></tbody></table>
    </section>
  </template>
</template>
