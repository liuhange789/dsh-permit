import path from 'node:path'
import { readText, readDir, statSafe, walk } from '../kit/fsx.js'

/**
 * Capability signals. Each entry names what a plugin can touch and the API call
 * that proves it, so a card can quote file and line rather than guess.
 */
export const SIGNALS = [
  {
    cap: 'files:read',
    label: 'reads files',
    risk: 1,
    re: /\b(readFile|readFileSync|createReadStream|readJson|readDir|readdir|opendir|stat|statSync|lstat|realpath)\s*\(/g,
  },
  {
    cap: 'files:write',
    label: 'writes or deletes files',
    risk: 3,
    re: /\b(writeFile|writeFileSync|createWriteStream|appendFile|mkdir|mkdtemp|rm|rmSync|unlink|rename|copyFile|chmod)\s*\(/g,
  },
  {
    cap: 'process:spawn',
    label: 'starts child processes',
    risk: 4,
    re: /\b(spawn|spawnSync|exec|execSync|execFile|execFileSync|fork)\s*\(/g,
    // `exec(` is also RegExp.prototype.exec, which every parser calls. Without
    // the child_process import it is a regex, not a fork bomb.
    accept: (source, match) => /child_process/.test(source) || /^(spawnSync|execSync|execFileSync)$/.test(match[1]),
  },
  {
    cap: 'code:eval',
    label: 'evaluates generated code',
    risk: 4,
    re: /\b(eval|new Function)\s*\(/g,
  },
  {
    cap: 'network:fetch',
    label: 'makes outbound requests',
    risk: 3,
    re: /\b(fetch|request|get)\s*\(\s*['"`]?https?:/g,
  },
  {
    cap: 'network:listen',
    label: 'opens a local port',
    risk: 2,
    re: /\.listen\s*\(/g,
  },
  {
    cap: 'env:read',
    label: 'reads environment variables',
    risk: 1,
    re: /process\.env/g,
  },
]

/** `function truncate(` is a definition, not a call, and must not be counted. */
export function isFunctionDefinition(text, index) {
  return /(?:^|[\s;{}])(?:async\s+)?function\s+$/.test(text.slice(Math.max(0, index - 32), index))
}

const SOURCE_EXTENSIONS = ['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']
const SKIP_DIRS = new Set(['node_modules', '.git', 'test', 'tests', 'coverage', '.github'])

/** Blank out comments while keeping line numbers stable. */
export function stripComments(text) {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, (block) => block.replace(/[^\n]/g, ' '))
    .replace(/(^|[^:])\/\/[^\n]*/g, (match) => match.replace(/[^\n]/g, ' '))
}

function lineOf(text, index) {
  let line = 1
  for (let i = 0; i < index && i < text.length; i += 1) if (text.charCodeAt(i) === 10) line += 1
  return line
}

function lineText(text, index) {
  const start = text.lastIndexOf('\n', index) + 1
  const end = text.indexOf('\n', index)
  const raw = text.slice(start, end === -1 ? text.length : end).trim()
  const redacted = redactSecrets(raw)
  return redacted.length > 180 ? `${redacted.slice(0, 179)}…` : redacted
}

const ENV_KEY_RE = /process\.env\.([A-Z][A-Z0-9_]{2,})/g
const ENV_INDEX_RE = /process\.env\[\s*['"`]([A-Z][A-Z0-9_]{2,})['"`]\s*\]/g
const URL_RE = /https?:\/\/[^\s'"`)\]}]+/g

const SECRET_ASSIGN_RE =
  /\b(bearer|token|api[-_]?key|apikey|secret|password|passwd|pwd|authorization|access[-_]?token|refresh[-_]?token|client[-_]?secret)\s*[:=]\s*['"]?[^\s'",;)}\]]+/gi
const LONG_SECRET_RE =
  /\b(?:sk-[a-z0-9_-]{16,}|ghp_[a-z0-9]{20,}|gho_[a-z0-9]{20,}|ghu_[a-z0-9]{20,}|npm_[a-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g

/**
 * Strip credential values from code fragments before they leave the plugin.
 * Key names (e.g. `process.env.MY_SECRET_KEY`) are kept; only the assigned
 * secret value is redacted.
 */
export function redactSecrets(text) {
  return String(text ?? '')
    .replace(SECRET_ASSIGN_RE, (match, key) => `${key.trim().toLowerCase()}=[redacted]`)
    .replace(LONG_SECRET_RE, '[redacted]')
}

/** Scan one plugin directory for capabilities, env keys and hosts. */
export async function scanPackage(dir, options = {}) {
  const entries = await walk(dir, { maxDepth: options.maxDepth ?? 4, deep: false, maxFileBytes: 512 * 1024 })
  const files = entries.filter((entry) => !entry.dir && SOURCE_EXTENSIONS.includes(path.extname(entry.name).toLowerCase()))
  const kept = files.filter((file) => {
    const rel = path.relative(dir, file.path).replace(/\\/g, '/')
    return !rel.split('/').some((part) => SKIP_DIRS.has(part))
  })
  const capabilities = new Map()
  const envKeys = new Set()
  const hosts = new Set()
  let scanned = 0
  let bytes = 0
  for (const file of kept) {
    const text = await readText(file.path, 512 * 1024)
    if (text === null) continue
    scanned += 1
    bytes += text.length
    const source = stripComments(text)
    for (const signal of SIGNALS) {
      signal.re.lastIndex = 0
      let match = signal.re.exec(source)
      let hits = 0
      while (match && hits < 3) {
        if (isFunctionDefinition(source, match.index) || (signal.accept && !signal.accept(source, match))) {
          match = signal.re.exec(source)
          continue
        }
        const line = lineOf(source, match.index)
        const key = `${path.relative(dir, file.path).replace(/\\/g, '/')}:${line}`
        const record = capabilities.get(signal.cap) ?? { ...signal, count: 0, evidence: [], lines: new Set() }
        if (record.lines.has(key)) {
          match = signal.re.exec(source)
          continue
        }
        record.lines.add(key)
        record.count += 1
        if (record.evidence.length < 3) {
          record.evidence.push({ file: path.relative(dir, file.path).replace(/\\/g, '/'), line, text: lineText(source, match.index) })
        }
        capabilities.set(signal.cap, record)
        hits += 1
        match = signal.re.exec(source)
      }
    }
    for (const re of [ENV_KEY_RE, ENV_INDEX_RE]) {
      re.lastIndex = 0
      let match = re.exec(source)
      while (match) {
        envKeys.add(match[1])
        match = re.exec(source)
      }
    }
    URL_RE.lastIndex = 0
    let url = URL_RE.exec(source)
    while (url) {
      hosts.add(redactSecrets(url[0].replace(/[.,;:]+$/, '')))
      url = URL_RE.exec(source)
    }
  }
  const list = [...capabilities.values()]
    .map(({ cap, label, risk, count, evidence }) => ({ cap, label, risk, count, evidence }))
    .sort((a, b) => b.risk - a.risk || a.cap.localeCompare(b.cap))
  const score = list.reduce((sum, item) => sum + item.risk, 0)
  const risk = score >= 8 ? 'high' : score >= 4 ? 'medium' : score === 0 ? 'none' : 'low'
  return {
    dir,
    files: scanned,
    bytes,
    truncated: entries.length >= 20000,
    capabilities: list,
    envKeys: [...envKeys].sort(),
    hosts: [...hosts].sort(),
    risk,
    score,
  }
}

/** Capability card for a package already installed in a profile. */
export async function cardFor(plugin) {
  const manifest = plugin.manifest ?? {}
  const scan = await scanPackage(plugin.dir)
  return {
    packageName: plugin.packageName ?? manifest.name,
    version: manifest.version ?? null,
    description: manifest.description ?? '',
    scan,
  }
}

/** Where the code actually lives: prefer lib/, fall back to src/ then the root. */
export async function mainCodeDir(packageDir) {
  for (const candidate of ['lib', 'dist', 'src']) {
    const dir = path.join(packageDir, candidate)
    if (await statSafe(dir)) {
      const entries = await readDir(dir)
      if (entries.length) return dir
    }
  }
  return packageDir
}
