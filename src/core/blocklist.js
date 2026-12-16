import path from 'node:path'
import { JsonStore } from '../kit/store.js'

/** Local block list: package names the user asked to be warned about. */
export class BlockList {
  constructor(dataDir) {
    this.store = new JsonStore(path.join(dataDir, 'blocklist.json'), { packages: [] })
  }

  async load() {
    const state = await this.store.load()
    if (!Array.isArray(state.packages)) state.packages = []
    return state
  }

  async list() {
    const state = await this.load()
    return [...state.packages].sort((a, b) => String(a.name).localeCompare(String(b.name)))
  }

  async has(name) {
    const packages = await this.list()
    return packages.some((entry) => entry.name === name)
  }

  async add(name, reason = '') {
    const clean = String(name ?? '').trim()
    if (!clean) throw new Error('block: empty package name')
    const state = await this.load()
    const existing = state.packages.find((entry) => entry.name === clean)
    if (existing) {
      existing.reason = reason || existing.reason
      existing.at = new Date().toISOString()
    } else {
      state.packages.push({ name: clean, reason: String(reason || ''), at: new Date().toISOString() })
    }
    await this.store.save(state)
    return existing ?? state.packages[state.packages.length - 1]
  }

  async remove(name) {
    const clean = String(name ?? '').trim()
    const state = await this.load()
    const before = state.packages.length
    state.packages = state.packages.filter((entry) => entry.name !== clean)
    await this.store.save(state)
    return before !== state.packages.length
  }
}
