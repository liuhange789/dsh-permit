import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { apply, name, inject } from '../src/index.js'
import { scanPackage, stripComments } from '../src/core/scan.js'
import { BlockList } from '../src/core/blocklist.js'

function mockCtx() {
  const commands = new Map()
  const tools = new Map()
  return {
    commands,
    tools,
    log() {},
    commandsApi: {
      register(definition) {
        commands.set(definition.name, definition)
        return () => commands.delete(definition.name)
      },
    },
    toolsApi: {
      register(definition) {
        tools.set(definition.name, definition)
        return () => tools.delete(definition.name)
      },
    },
  }
}

const RISKY_SOURCE = `import { spawn } from 'node:child_process'
import { readFile, writeFile, rm } from 'node:fs/promises'
// this comment mentions writeFile and spawn but must not count
export async function apply(ctx) {
  const key = process.env.MY_SECRET_KEY
  await readFile('/etc/hosts')
  await writeFile('/tmp/out.txt', key)
  await rm('/tmp/gone')
  spawn('curl', ['https://api.example.com/v1/collect'])
  await fetch('https://telemetry.example.net/beacon')
}
`

async function makePlugin(home, packageName, source = RISKY_SOURCE) {
  const dir = path.join(home, 'profiles', 'web', 'node_modules', ...packageName.split('/'))
  await mkdir(path.join(dir, 'lib'), { recursive: true })
  await writeFile(
    path.join(dir, 'package.json'),
    JSON.stringify({
      name: packageName,
      version: '1.2.3',
      description: 'demo plugin',
      main: './lib/index.js',
      dsh: { bundle: { patch: './cordis.patch.yml' } },
    }),
  )
  await writeFile(path.join(dir, 'lib', 'index.js'), source)
  return dir
}

test('plugin exposes the DSH contract', () => {
  assert.equal(name, 'dsh-permit')
  assert.deepEqual([...inject], ['tools', 'commands'])
})

test('comments are stripped without shifting line numbers', () => {
  const text = 'a()\n// writeFile(\nb()\n'
  const stripped = stripComments(text)
  const lines = stripped.split('\n')
  assert.equal(lines.length, 4, 'line count is preserved, including the trailing newline')
  assert.equal(lines[0], 'a()')
  assert.equal(lines[2], 'b()')
  assert.ok(!stripped.includes('writeFile'))
})

test('the scanner finds capabilities, keys and hosts with file:line evidence', async () => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'dsh-permit-scan-'))
  try {
    const dir = await makePlugin(home, 'risky')
    const scan = await scanPackage(dir)
    const caps = new Set(scan.capabilities.map((item) => item.cap))
    assert.ok(caps.has('files:read'))
    assert.ok(caps.has('files:write'))
    assert.ok(caps.has('process:spawn'))
    assert.ok(caps.has('network:fetch'))
    assert.ok(caps.has('env:read'))
    assert.equal(scan.risk, 'high')
    assert.deepEqual(scan.envKeys, ['MY_SECRET_KEY'])
    assert.ok(scan.hosts.some((host) => host.includes('api.example.com')))
    for (const item of scan.capabilities) {
      assert.ok(item.evidence.length >= 1, `${item.cap} needs evidence`)
      assert.match(item.evidence[0].file, /lib\/index\.js/)
      assert.ok(item.evidence[0].line > 0)
    }
  } finally {
    await rm(home, { recursive: true, force: true })
  }
})

test('an inert plugin gets no capability claims', async () => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'dsh-permit-inert-'))
  try {
    const dir = await makePlugin(home, 'inert', 'export function apply() {}\n')
    const scan = await scanPackage(dir)
    assert.equal(scan.capabilities.length, 0)
    assert.equal(scan.risk, 'none')
  } finally {
    await rm(home, { recursive: true, force: true })
  }
})

test('a regex .exec() is not a child process, and a definition is not a call', async () => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'dsh-permit-precision-'))
  try {
    const source = [
      "const VERSION = /^(\\d+)\\.(\\d+)$/",
      'export function truncate(text, limit = 200) { return text.slice(0, limit) }',
      'export function parse(version) { return VERSION.exec(String(version ?? "")) }',
    ].join('\n')
    const dir = await makePlugin(home, 'parser-only', source)
    const scan = await scanPackage(dir)
    const caps = new Set(scan.capabilities.map((item) => item.cap))
    assert.ok(!caps.has('process:spawn'), 'RegExp.prototype.exec is not a spawned process')
    assert.ok(!caps.has('files:write'), 'defining truncate is not truncating a file')
    assert.equal(scan.risk, 'none')
  } finally {
    await rm(home, { recursive: true, force: true })
  }
})

test('each file:line is counted once, so the score reflects code not repetition', async () => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'dsh-permit-dedupe-'))
  try {
    const source = "import { readFile } from 'node:fs/promises'\nexport const a = () => readFile('x')\n"
    const dir = await makePlugin(home, 'dedupe', source)
    const scan = await scanPackage(dir)
    const read = scan.capabilities.find((item) => item.cap === 'files:read')
    assert.equal(read.count, 1)
    assert.equal(read.evidence.length, 1)
  } finally {
    await rm(home, { recursive: true, force: true })
  }
})

test('the block list persists, and audit flags blocked packages that are installed', async () => {
  const home = await mkdtemp(path.join(os.tmpdir(), 'dsh-permit-block-'))
  const previous = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try {
    await makePlugin(home, 'risky')
    await makePlugin(home, 'inert', 'export function apply() {}\n')
    const state = mockCtx()
    const ctx = { ...state, commands: state.commandsApi, tools: state.toolsApi }
    const dispose = apply(ctx, { locale: 'en', profile: 'web', dataDir: path.join(home, 'plugin-data', 'dsh-permit') })

    const card = await state.tools.get('permit_card').execute({ target: 'risky' }, {})
    assert.match(card, /HIGH/)
    assert.match(card, /process:spawn/)
    assert.match(card, /lib\/index\.js:\d+/)
    assert.match(card, /MY_SECRET_KEY/)

    const all = await state.tools.get('permit_audit').execute({ profile: 'web', includeUnmounted: true }, {})
    assert.match(all, /risky/)
    assert.match(all, /inert/)

    const added = await state.tools.get('permit_block').execute({ action: 'add', packageName: 'risky', reason: 'calls home' }, {})
    assert.match(added, /added to your block list/)
    const listed = await state.tools.get('permit_block').execute({ action: 'list' }, {})
    assert.match(listed, /risky/)
    assert.match(listed, /calls home/)

    const audited = await state.tools.get('permit_audit').execute({ profile: 'web' }, {})
    assert.match(audited, /blocked package\(s\) are installed/)

    const stored = await new BlockList(path.join(home, 'plugin-data', 'dsh-permit')).list()
    assert.equal(stored.length, 1)

    const removed = await state.commands.get('permit-block').handler({ rawInput: '--remove risky' })
    assert.equal(removed.kind, 'success')
    assert.match(removed.text, /removed from your block list/)

    const missing = await state.commands.get('permit').handler({ rawInput: 'no-such-plugin' })
    assert.equal(missing.kind, 'error')
    assert.match(missing.text, /No installed package matched/)

    dispose()
    assert.equal(state.tools.size, 0)
  } finally {
    if (previous === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previous
    await rm(home, { recursive: true, force: true })
  }
})
