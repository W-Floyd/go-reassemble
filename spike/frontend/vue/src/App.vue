<script setup lang="ts">
import { computed, ref } from 'vue'
import BrowsePage from './BrowsePage.vue'
import StatusPage from './StatusPage.vue'

const hash = ref(location.hash)
addEventListener('hashchange', () => { hash.value = location.hash })
const browsing = computed(() => /^#browse(=|$)/.test(hash.value)), prefix = computed(() => decodeURIComponent(hash.value.split('=')[1] ?? ''))
</script>

<template>
  <header><h1>reassemble mount</h1><nav><a href="#status" :aria-current="!browsing || undefined">Status</a> <a href="#browse" :aria-current="browsing || undefined">Browse</a></nav></header>
  <main><BrowsePage v-if="browsing" :prefix="prefix" /><StatusPage v-else /></main>
</template>
