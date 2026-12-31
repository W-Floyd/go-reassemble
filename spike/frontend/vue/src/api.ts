export interface Task { id: number; op: string; object: string; unit: string; done: number; total: number; seconds: number; left: number }
export interface WaitingFile { name: string; size: number; state: string; due: number }
export interface Status { store: string; dir: string; paused: boolean; trash: number; free: number; total: number; files: WaitingFile[]; tasks: Task[] }
export interface Ref { name: string; id: string; size: number }
export interface RefDir { dirs: string[]; refs: Ref[] }

export async function get<T>(path: string): Promise<T> {
  const r = await fetch(path)
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText)
  return r.json()
}

export async function post(path: string): Promise<void> {
  const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText)
}

export function bytes(n: number): string {
  let i = 0
  while (n >= 1000 && i < 4) { n /= 1000; i++ }
  return (i ? n.toFixed(1) : n) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][i]
}

export const lasts = (s: number) => s < 90 ? Math.ceil(s) + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : (s / 3600).toFixed(1) + ' h'
