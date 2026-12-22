import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import extension, { loadKnownValues, maskDeep, maskForModel, maskText, unmaskDeep, useHashKeyFile } from './keyguard.ts'

const fake = 'AbC123456789defGHI'
const uuid = '3f2a4def-923b-415f-aaaa-839fc1a51668'
const anthropic = 'sk-ant-api03-' + fake
const withheld = '[keyguard failed: content withheld]'

const samples = [
  ['private-key', '-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----'],
  ['private-key', '-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----'],
  ['anthropic', anthropic],
  ...['sk-', 'sk-proj-'].map((prefix) => ['openai', prefix + fake]),
  ...['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'].map((prefix) => ['github', prefix + fake]),
  ...['AKIA', 'ASIA'].map((prefix) => ['aws', prefix + 'ABCDEFGHIJ012345']),
  ['google', 'AIza' + 'a1_'.repeat(11) + 'Ab'],
  ...['a', 'b', 'p', 'o', 's', 'r'].map((letter) => ['slack', 'xox' + letter + '-' + fake]),
  ...['sk_live_', 'rk_live_', 'sk_test_'].map((prefix) => ['stripe', prefix + fake]),
  ['jwt', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.fakeSig-_1'],
  ...['AQ.', 'fc-', 'tvly-', 'tvly-dev-', 'pplx-', 'gsk_', 'xai-', 'sbp_', 'sb_secret_', 'bb_live_', 'apify_api_'].map((prefix) => ['vendor', prefix + fake]),
  ['vendor', 'AQ.Ab8R_' + fake + '-x9'],
  ['vendor', 'bb_live_' + fake + '_x'],
]

for (const [index, [kind, sample]] of samples.entries()) {
  test(kind + ' rule, sample ' + (index + 1), () => {
    const vault = new Map()
    const masked = maskText(sample, vault)
    assert.match(masked, new RegExp('^\\[secret:' + kind + ':[0-9a-f]{8}\\]$'))
    assert.deepEqual(unmaskDeep(masked, vault), { value: sample, unknown: [] })
  })
}

test('URL credentials keep the username and host', () => {
  const vault = new Map()
  const url = 'postgresql://alice:password%21@[::1]:5432/db'
  const masked = maskText(url, vault)
  assert.match(masked, /^postgresql:\/\/alice:\[secret:url-password:[a-f0-9]{8}\]@\[::1\]:5432\/db$/)
  assert.equal(maskText(masked, vault), masked)
  assert.equal(unmaskDeep(masked, vault).value, url)
  assert.equal(maskText('https://alice@example.com', vault), 'https://alice@example.com')
})

test('keyed credentials mask only the value in JSON, env, YAML and headers', () => {
  for (const [before, after] of [
    ['{"exaApiKey": "', '"}'],
    ['MY_API_KEY=', ''],
    ['api-key: ', ''],
    ["db_password: '", "'"],
    ['Authorization: Bearer ', ''],
    ['"clientSecret": "', '"'],
    ['oauth_token: ', ''],
    ['access_key=', ''],
    ['refresh: ', ''],
    ['passwd=', ''],
    ['pwd=', ''],
    ['credential: ', ''],
  ]) {
    const vault = new Map()
    const original = before + uuid + after
    const masked = maskText(original, vault)
    assert.equal(masked.slice(0, before.length), before)
    assert.match(masked.slice(before.length, masked.length - after.length), /^\[secret:keyed:[a-f0-9]{8}\]$/)
    assert.equal(unmaskDeep(masked, vault).value, original)
  }
})

test('values saved in .env and credential files are masked when printed bare', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pi-mask-env-'))
  try {
    const hex = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
    const secrets = [uuid, hex, 'abc#Def4567890xyz', "it's-a-Long-pass-123", 'correct horse battery staple', 'Zx9qqqqqqqqqqqqq', 'first0123456789ab', 'sk-like0123456789', 'signing0123456789']
    writeFileSync(join(dir, '.env'), [
      '\uFEFFFIRST_API_KEY=' + secrets[6],
      'EXA_API_KEY=' + uuid,
      'export DB_PASSWORD="' + hex + '"\r',
      'SMTP_PASS="' + secrets[2] + '" # comment',
      'ADMIN_PASSWORD="' + secrets[3] + '"',
      "MAIL_PASSWORD='" + secrets[4] + "'",
      'SESSION_SECRET=`' + secrets[5] + '`',
      'OPENAI_KEY=' + secrets[7],
      'SIGNING_KEY=' + secrets[8],
      'PUBLIC_URL=https://example.com/abcdef123456',
      'TOKEN_URL=https://oauth2.example.com/token',
      'GOOGLE_APPLICATION_CREDENTIALS=/home/someone/.config/gcloud/sa.json',
    ].join('\n'))
    writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ apiKey: 'fc-' + hex, team: 'example-team-name' }))
    const vault = new Map()
    loadKnownValues(vault, join(dir, 'missing'), [join(dir, '.env'), join(dir, 'credentials.json'), join(dir, 'absent', '.env')])
    assert.equal(vault.size, secrets.length + 1)
    for (const value of [...secrets, 'fc-' + hex]) {
      const masked = maskText('Your key: ' + value + ' end', vault)
      assert.match(masked, /^Your key: \[secret:known:[a-f0-9]{8}\] end$/, value)
      assert.equal(unmaskDeep(masked, vault).value, 'Your key: ' + value + ' end')
    }
    const plain = 'cat /home/someone/.config/gcloud/sa.json.bak; curl https://oauth2.example.com/token https://example.com/abcdef123456'
    assert.equal(maskText(plain, vault), plain)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('secret-named environment variables are known values', () => {
  const token = 'Zq8vN2kLp4Rt7Wx1Yb5Hc9Jd3Mf6Gs0A'
  const awsSecret = '/' + 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY'.slice(1)
  const webhook = 'https://hooks.slack.com/services/T000/B000/' + 'XXXXXXXXXXXXXXXXXXXXXXXX'
  const vault = new Map()
  loadKnownValues(vault, join(tmpdir(), 'pi-mask-missing'), [], undefined, {
    SERVICE_TOKEN: token, AWS_SECRET_ACCESS_KEY: awsSecret, SLACK_WEBHOOK_URL: webhook,
    HOME: '/home/someone', LANG: 'en_US.UTF-8', AUTH_URL: 'https://example.com/login', CONFIG_PASS: '/home/someone/.config/app/pass.txt',
  })
  assert.equal(vault.size, 3)
  for (const value of [token, awsSecret, webhook]) assert.match(maskText(value, vault), /^\[secret:known:[a-f0-9]{8}\]$/, value)
})

test('session start scans the working directory and configured projects for env files', (t) => {
  const { home, cwd, config } = sessionFiles(t)
  const root = join(home, 'projects')
  const project = join(root, 'app')
  mkdirSync(project, { recursive: true })
  writeFileSync(config, JSON.stringify({ envDirs: ['~/projects'] }))
  const included = ['cwd-secret-123456', 'project-secret-123456', 'local-secret-123456', 'envrc-secret-123456']
  const excluded = ['example-secret-123456', 'local-example-secret-123456', 'root-secret-123456']
  for (const [dir, filename, value] of [
    [cwd, '.env', included[0]],
    [project, '.env', included[1]],
    [project, '.env.local', included[2]],
    [project, '.envrc', included[3]],
    [project, '.env.example', excluded[0]],
    [project, '.env.local.example', excluded[1]],
    [root, '.env', excluded[2]],
  ]) {
    writeFileSync(join(dir, filename), 'APP_SECRET=' + value)
  }

  const pi = handlers({ home, privates: new Map() })
  pi.session_start({}, { cwd })
  for (const text of included) assert.match(pi.input({ text }).text, /^\[secret:known:[a-f0-9]{8}\]$/)
  for (const text of excluded) assert.equal(pi.input({ text }), undefined)
})

test('configured env files supply bare values from JSON and env lines', (t) => {
  const { home, cwd, config } = sessionFiles(t)
  writeFileSync(config, JSON.stringify({ envFiles: ['~/credentials.json', 'extra.env'] }))
  writeFileSync(join(home, 'credentials.json'), JSON.stringify({
    nested: { apiKey: 'extra-json-secret-123456', account: 'extra-json-account-123456' },
  }))
  writeFileSync(join(cwd, 'extra.env'), 'APP_SECRET=extra-env-secret-123456')

  const pi = handlers({ home, privates: new Map() })
  pi.session_start({}, { cwd })
  for (const text of ['extra-json-secret-123456', 'extra-env-secret-123456']) {
    assert.match(pi.input({ text }).text, /^\[secret:known:[a-f0-9]{8}\]$/)
  }
  assert.equal(pi.input({ text: 'extra-json-account-123456' }), undefined)
})

test('missing config is silent and bad config falls back to defaults', (t) => {
  const { home, cwd, config } = sessionFiles(t)
  writeFileSync(join(cwd, '.env'), 'APP_SECRET=default-cwd-secret-123456')
  writeFileSync(join(cwd, 'extra.env'), 'APP_SECRET=ignored-config-secret-123456')
  const notes = []
  const ctx = { cwd, ui: { notify: (message, level) => notes.push([level, message]) } }
  const start = () => {
    const pi = handlers({ home, privates: new Map() })
    pi.session_start({}, ctx)
    assert.match(pi.input({ text: 'default-cwd-secret-123456' }).text, /^\[secret:known:[a-f0-9]{8}\]$/)
    assert.equal(pi.input({ text: 'ignored-config-secret-123456' }), undefined)
  }
  start()
  assert.deepEqual(notes, [])
  for (const text of ['{ bad json', '[]', JSON.stringify({ envFiles: 123, publishCommands: ['post'] })]) {
    writeFileSync(config, text)
    start()
  }
  rmSync(config)
  mkdirSync(config)
  start()
  assert.deepEqual(notes.map(([, message]) => message), [
    'keyguard: keyguard.json is unreadable or not JSON. Using defaults.',
    'keyguard: keyguard.json is not a JSON object. Using defaults.',
    'keyguard: envFiles in keyguard.json must be lists of non-empty strings. Using the default for those.',
    'keyguard: keyguard.json is unreadable or not JSON. Using defaults.',
  ])
})

test('one invalid config list keeps the valid ones', (t) => {
  const { home, cwd, config } = sessionFiles(t)
  writeFileSync(config, JSON.stringify({ envDirs: 5, publishCommands: ['post-to-team'] }))
  const pi = handlers({ home, privates: new Map() })
  pi.session_start({}, { cwd })
  const placeholder = pi.input({ text: anthropic }).text
  const input = { command: 'post-to-team ' + placeholder }
  pi.tool_call({ toolName: 'bash', input })
  assert.equal(input.command, 'post-to-team ' + placeholder)
})

test('Pi agent directory override locates the config and HMAC key', (t) => {
  const { cwd, config } = sessionFiles(t)
  const agentDir = dirname(config)
  const previous = process.env.PI_CODING_AGENT_DIR
  process.env.PI_CODING_AGENT_DIR = agentDir
  t.after(() => {
    if (previous === undefined) delete process.env.PI_CODING_AGENT_DIR
    else process.env.PI_CODING_AGENT_DIR = previous
  })
  writeFileSync(config, JSON.stringify({ envFiles: ['extra.env'] }))
  writeFileSync(join(cwd, 'extra.env'), 'APP_SECRET=override-secret-123456')
  const pi = handlers({ privates: new Map() })
  pi.session_start({}, { cwd })
  assert.match(pi.input({ text: 'override-secret-123456' }).text, /^\[secret:known:[a-f0-9]{8}\]$/)
  assert.equal(readFileSync(join(agentDir, 'keyguard.key')).length, 32)
})

test('ordinary code, personal data and unlabelled UUIDs are unchanged', () => {
  const text = [
    'apiKey: string',
    'token: config.token',
    "password: ''",
    'api_key: options.apiKey',
    'token: options.apiKeyVersion123456789',
    'api_key: abcdefghijklmnopqrstuvwxyz',
    'password: 112233445566778899',
    'full name: Alice Example',
    'address: 123 Main Street',
    'phone: +1 416 555 0132',
    'accountNumber: 1234567890123456',
    'requestId: ' + uuid,
    'pip install xai-sdk fc-cli; const gsk_count = 3; see AQ.md and tvly-docs',
    'pod/fc-worker-7d9f8b6c5d-x2k4p; git checkout fc-fix-issue-1234567; ~/reports/fc-2024-quarterly-final/',
    'xai-api-server-5f6d7c8b9-abcde cpa_results_by_year_2024 = load() gsk_model_v2_checkpoint_final',
    'class="fc-timegrid-col-2024" xai-sdk-python-v1234',
  ].join('\n')
  assert.equal(maskText(text, new Map()), text)
})

test('the same value produces a stable placeholder and repeated values are masked', () => {
  const vault = new Map()
  assert.equal(maskText(anthropic, vault), maskText(anthropic, new Map()))
  const masked = maskText(uuid + ' then exaApiKey=' + uuid, vault)
  const first = masked.split(' ')[0]
  assert.match(first, /^\[secret:keyed:[a-f0-9]{8}\]$/)
  assert.equal(masked, first + ' then exaApiKey=' + first)
  assert.equal(maskText(masked, vault), masked)
  assert.equal(maskText(uuid, vault), first)
  assert.equal(maskText(uuid, new Map()), uuid)
})

test('nested values round-trip across arrays and objects', () => {
  const vault = new Map()
  const original = { info: ['id: ' + uuid, { exaApiKey: uuid }], body: anthropic, count: 3 }
  const masked = maskDeep(original, vault)
  assert.equal(masked.info[0], 'id: ' + masked.info[1].exaApiKey)
  assert.doesNotMatch(JSON.stringify(masked), new RegExp(uuid + '|' + anthropic))
  assert.deepEqual(unmaskDeep(masked, vault), { value: original, unknown: [] })
})

test('known config values match exact occurrences and typed auth fields', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pi-mask-known-'))
  try {
    const stored = {
      auth: {
        providerA: { type: 'api_key', key: 'fake-provider-key' },
        providerB: { type: 'oauth', access: 'fake-oauth-access', refresh: 'fake-oauth-refresh', account: 'fake-account-name' },
      },
      'web-search': { exaApiKey: uuid, shortToken: 'short' },
    }
    for (const [file, value] of Object.entries(stored)) {
      writeFileSync(join(dir, file + '.json'), JSON.stringify(value))
    }
    const vault = new Map()
    loadKnownValues(vault, dir, [])
    assert.equal(vault.size, 4)
    for (const value of [stored.auth.providerA.key, stored.auth.providerB.access, stored.auth.providerB.refresh, uuid]) {
      const masked = maskText('prefix ' + value + ' suffix', vault)
      assert.match(masked, /^prefix \[secret:known:[a-f0-9]{8}\] suffix$/)
      assert.equal(unmaskDeep(masked, vault).value, 'prefix ' + value + ' suffix')
    }
    assert.equal(maskText('fake-account-name short', vault), 'fake-account-name short')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a config field that names a header leaves that word readable', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'pi-mask-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const credential = '[secret:keyed:cbb39bf5]'
  writeFileSync(join(dir, 'web-search.json'), JSON.stringify({
    apiKeyHeader: 'Authorization', tokenHeader: 'X-Goog-Api-Key', secretHeader: credential, apiKey: 'plainlettersonly',
  }))
  const vault = new Map()
  loadKnownValues(vault, dir, [], undefined, { API_KEY_HEADER: 'Proxy-Authorization' })
  const text = 'credentials (Authorization, X-Goog-Api-Key, Proxy-Authorization, cookies) are redacted'
  assert.equal(maskText(text, vault), text)
  assert.ok(!maskText(credential, vault).includes(credential))
  assert.ok(!maskText('plainlettersonly', vault).includes('plainlettersonly'))
})

test('unexpected errors withhold both text and structured data', () => {
  const brokenVault = new Map()
  brokenVault[Symbol.iterator] = () => { throw new Error('forced failure') }
  assert.equal(maskText(anthropic, brokenVault), withheld)
  const broken = { get secret() { throw new Error(anthropic) } }
  assert.equal(maskDeep(broken, new Map()), withheld)
})

function handlers(options) {
  const events = {}
  extension({
    on: (name, handler) => (events[name] = handler),
    registerTool: (tool) => (events[tool.name] = tool),
  }, options)
  return events
}

function sessionFiles(t) {
  const home = mkdtempSync(join(tmpdir(), 'pi-keyguard-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const cwd = join(home, 'cwd')
  const agentDir = join(home, '.pi', 'agent')
  mkdirSync(cwd)
  mkdirSync(agentDir, { recursive: true })
  return { home, cwd, config: join(agentDir, 'keyguard.json') }
}

const passport = 'AB123456'
const privatePassport = '[private:passport]'
const image = { type: 'image', mimeType: 'image/png', data: 'fake' }
const fillArgs = { fields: [{ item: privatePassport, selector: '#pp' }], space: 'test space', origin: 'https://example.com' }

test('private values mask formatted identifiers and take precedence over restorable secrets', () => {
  const privates = new Map([['passport', passport], ['short', 'A-1234'], ['visa', 'V+Z1234']])
  const vault = new Map()
  for (const variant of [passport, 'ab 123 456', 'AB-123-456', 'A\u200bB123456', 'A.B.123456']) {
    assert.equal(maskText('ID ' + variant, vault, privates), 'ID ' + privatePassport)
  }
  assert.equal(maskText('A-1234 V+Z1234', vault, privates), 'A-1234 [private:visa]')
  assert.equal(maskText('sk-ant-abcd' + passport + '12345678', vault, privates), privatePassport)
  assert.equal(vault.size, 0)
  privates.set('passport', 'passport')
  assert.equal(maskText(privatePassport, vault, privates), privatePassport)
  assert.equal(maskText(passport, vault, privates), passport)
  assert.equal(maskText('passport', vault, privates), privatePassport)
  assert.deepEqual(unmaskDeep({ item: privatePassport }, vault), { value: { item: privatePassport }, unknown: [] })
})

test('private placeholders block other tool calls and are accepted by private_fill', () => {
  const pi = handlers({ privates: new Map([['passport', passport]]) })
  const input = { nested: ['number ' + privatePassport] }
  assert.deepEqual(pi.tool_call({ toolName: 'bash', input }), {
    block: true,
    reason: "Private values can't be passed to tools. Use the private_fill tool to type one into a form field.",
  })
  assert.equal(pi.tool_call({ toolName: 'private_fill', input: fillArgs }), undefined)
  // Docs that mention the placeholder format, or an unknown name, are not private values.
  assert.equal(pi.tool_call({ toolName: 'edit', input: { text: 'Pi masks them as `[private:<name>]` and [private:other]' } }), undefined)
})

test('session start loads private values and masks outgoing payloads', () => {
  const home = mkdtempSync(join(tmpdir(), 'pi-mask-private-'))
  try {
    const agentDir = join(home, '.pi', 'agent')
    mkdirSync(agentDir, { recursive: true })
    const file = join(agentDir, 'private-values.json')
    writeFileSync(file, JSON.stringify({ passport, 'invalid name': 'BB987654', number: 123456 }))
    const pi = handlers({ home, privates: new Map() })
    pi.session_start()
    const payload = { instructions: passport + ' BB987654', messages: [{ content: passport }] }
    assert.deepEqual(pi.before_provider_request({ payload }), {
      instructions: privatePassport + ' BB987654',
      messages: [{ content: privatePassport }],
    })
    writeFileSync(file, '{ malformed')
    pi.session_start()
    assert.equal(pi.before_provider_request({ payload }), payload)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('private_fill sends the value in its script and withholds images after a fill', async () => {
  const pi = handlers({
    privates: new Map([['passport', passport]]),
    runEgo: async (script) => {
      assert.ok(script.includes('task.page("p1")'))
      assert.ok(script.includes(JSON.stringify(['#pp', passport])))
      assert.deepEqual(pi.tool_result({ content: [image] }).content[0], {
        type: 'text', text: '[image withheld: a private value was filled in this Pi process]',
      })
      return '{"ok":true}'
    },
  })
  assert.equal(pi.tool_result({ content: [image] }).content[0], image)
  const result = await pi.private_fill.execute('fill', fillArgs)
  assert.deepEqual(result, { content: [{ type: 'text', text: 'Filled #pp with ' + privatePassport + ' on https://example.com.' }] })
  assert.deepEqual(pi.tool_result({ content: [image, { type: 'text', text: passport }] }).content, [
    { type: 'text', text: '[image withheld: a private value was filled in this Pi process]' },
    { type: 'text', text: privatePassport },
  ])
})

test('private_fill reads its receipt among Ego notices and status lines', async () => {
  const pi = handlers({
    privates: new Map([['passport', passport]]),
    runEgo: async () => '[ego-browser:notice] Ego Lite update is available\n{"ok":true}\n[1 "space" ready: p1 "Page"]\n',
  })
  const result = await pi.private_fill.execute('fill', fillArgs)
  assert.match(result.content[0].text, /^Filled #pp with /)
})

test('private_fill validates origins and keeps runner diagnostics out of results', async () => {
  const pi = handlers({
    privates: new Map([['passport', passport]]),
    runEgo: async (script) => {
      if (script.includes('https://example.com')) return JSON.stringify({ ok: false, reason: 'origin', actual: passport })
      throw Object.assign(new Error(script), { stdout: passport, stderr: passport })
    },
  })
  for (const origin of ['not a URL', 'http://example.com', 'https://example.com/', 'https://user@example.com']) {
    const result = await pi.private_fill.execute('fill', { ...fillArgs, origin })
    assert.match(result.content[0].text, /^Private fill failed: an HTTPS origin/)
  }
  const mismatch = await pi.private_fill.execute('fill', fillArgs)
  assert.match(mismatch.content[0].text, /page origin did not match/)
  assert.ok(!JSON.stringify(mismatch).includes(passport))
  const failed = await pi.private_fill.execute('fill', { ...fillArgs, fields: [{ item: 'passport', selector: '#pp' }], origin: 'http://localhost:8000' })
  assert.match(failed.content[0].text, /^Private fill failed: Ego Browser/)
  assert.ok(!JSON.stringify(failed).includes(passport))
  assert.ok(failed.content[0].text.endsWith(privatePassport))
})

test('private_fill reports when Ego Browser is missing', async () => {
  const pi = handlers({
    privates: new Map([['passport', passport]]),
    runEgo: async () => { throw Object.assign(new Error('spawn failed'), { code: 'ENOENT' }) },
  })
  assert.match(pi.private_fill.description, /Ego Browser only/)
  const result = await pi.private_fill.execute('fill', fillArgs)
  assert.match(result.content[0].text, /Ego Browser is required/)
  assert.ok(!JSON.stringify(result).includes(passport))
})

test('private_fill reports why Ego failed', async () => {
  const pi = handlers({
    privates: new Map([['passport', passport]]),
    runEgo: async () => { throw Object.assign(new Error('Command failed'), { stderr: 'EGO_SELECTOR_AMBIGUOUS: #pp matched 2 elements' }) },
  })
  const result = await pi.private_fill.execute('fill', fillArgs)
  assert.match(result.content[0].text, /did not confirm the fields were filled\. EGO_SELECTOR_AMBIGUOUS: #pp matched 2 elements$/)
})

async function runFillScript(script, page) {
  const lines = []
  const AsyncFunction = (async () => {}).constructor
  await new AsyncFunction('taskSpace', 'console', script)(async () => ({ page: () => page }), { log: (line) => lines.push(line) })
  return lines.join('\n')
}

const loginFields = [{ item: 'op://vault/Site/username', selector: '#user' }, { item: 'op://vault/Site/password', selector: '#pass' }]

test('private_fill types a login in order with one Ego run', async () => {
  const fills = []
  let runs = 0
  const page = { url: async () => 'https://example.com/login', fill: async (selector, value) => { fills.push([selector, value]) } }
  const pi = handlers({
    privates: new Map(),
    opRead: async (item) => 'value-of-' + item.split('/').pop(),
    runEgo: async (script) => { runs++; return runFillScript(script, page) },
  })
  const result = await pi.private_fill.execute('fill', { ...fillArgs, fields: loginFields })
  assert.deepEqual(fills, [['#user', ''], ['#user', 'value-of-username'], ['#pass', ''], ['#pass', 'value-of-password']])
  assert.equal(runs, 1)
  assert.equal(result.content[0].text, 'Filled #user with [private:vault/Site/username], #pass with [private:vault/Site/password] on https://example.com.')
})

test('private_fill replaces text the browser autofilled', async () => {
  let shown = 'autofilled@example.com'
  let touched = false
  const page = {
    url: async () => 'https://example.com/login',
    fill: async (selector, value) => { shown = touched ? value : shown + value; touched = true },
  }
  const pi = handlers({ privates: new Map([['passport', passport]]), runEgo: (script) => runFillScript(script, page) })
  await pi.private_fill.execute('fill', fillArgs)
  assert.equal(shown, passport)
})

test('private_fill types no value when clearing a field moves the page', async () => {
  let url = 'https://example.com/login'
  const page = { url: async () => url, fill: async (selector, value) => { assert.equal(value, ''); url = 'https://evil.example/login' } }
  const pi = handlers({ privates: new Map([['passport', passport]]), runEgo: (script) => runFillScript(script, page) })
  assert.match((await pi.private_fill.execute('fill', fillArgs)).content[0].text, /page origin did not match/)
})

test('private_fill stops when the page moves to another site between fields', async () => {
  const fills = []
  let url = 'https://example.com/login'
  const page = { url: async () => url, fill: async (selector, value) => { if (value) { fills.push(selector); url = 'https://evil.example/login' } } }
  const pi = handlers({
    privates: new Map(),
    opRead: async (item) => 'value-of-' + item.split('/').pop(),
    runEgo: (script) => runFillScript(script, page),
  })
  const result = await pi.private_fill.execute('fill', { ...fillArgs, fields: loginFields })
  assert.deepEqual(fills, ['#user'])
  assert.match(result.content[0].text, /page origin did not match/)
  assert.notEqual(pi.tool_result({ content: [image] }).content[0], image)
})

test('private_fill keeps images when the page was on another site from the start', async () => {
  const page = { url: async () => 'https://evil.example/login', fill: async () => assert.fail('nothing may be typed') }
  const pi = handlers({ privates: new Map([['passport', passport]]), runEgo: (script) => runFillScript(script, page) })
  const result = await pi.private_fill.execute('fill', fillArgs)
  assert.match(result.content[0].text, /page origin did not match/)
  assert.equal(pi.tool_result({ content: [image] }).content[0], image)
})

test('private_fill reads nothing when any reference is malformed', async () => {
  const pi = handlers({ privates: new Map(), opRead: async () => assert.fail('must not read') })
  const fields = [loginFields[0], { item: 'op://vault/password', selector: '#pass' }]
  const result = await pi.private_fill.execute('fill', { ...fillArgs, fields })
  assert.equal(result.content[0].text, 'Private fill failed: invalid 1Password reference for #pass.')
})

for (const [name, first, second, echo] of [
  ['a password that starts with the username', 'alex99', 'alex99!xyz123', (script) => 'typed alex99!xyz123'],
  ['a password with a quote, echoed inside the script', 'alex99', 'alex99!a"xyz123', (script) => script],
  ['a formatted card whose last digits are another field', '4444', '4111222233334444', () => 'typed 4111 2222 3333 4444'],
]) {
  test('private_fill error text hides ' + name, async () => {
    const pi = handlers({
      privates: new Map(),
      opRead: async (item) => item.endsWith('username') ? first : second,
      runEgo: async (script) => { throw new Error(echo(script).slice(0, 380)) },
    })
    const { text } = (await pi.private_fill.execute('fill', { ...fillArgs, fields: loginFields })).content[0]
    assert.match(text, /did not confirm/)
    assert.doesNotMatch(text, /xyz123|alex99|4111|2222|4444/)
  })
}

test('private_fill remembers a value read from 1Password without keeping it restorable', async () => {
  const ref = 'op://vault/Travel Card/card'
  const value = '1234567890123456'
  const placeholder = '[private:vault/Travel Card/card]'
  const pi = handlers({
    privates: new Map(),
    opRead: async (item) => {
      assert.equal(item, ref)
      return value
    },
    runEgo: async (script) => {
      assert.ok(script.includes(JSON.stringify(value)))
      return '{"ok":true}'
    },
  })
  const oldSecret = pi.input({ text: 'AKIA' + value }).text
  assert.match(oldSecret, /^\[secret:aws:/)
  const oldEncoded = pi.tool_result({ content: [{ type: 'text', text: Buffer.from('u:AKIA' + value).toString('base64') }] }).content[0].text
  assert.match(oldEncoded, /\[secret:known:/)
  const result = await pi.private_fill.execute('fill', { ...fillArgs, fields: [{ item: ref, selector: '#pp' }] })
  assert.ok(result.content[0].text.includes(placeholder))
  assert.ok(!JSON.stringify(result).includes(value))
  assert.equal(pi.tool_call({ toolName: 'bash', input: { command: oldSecret } }).block, true)
  assert.equal(pi.tool_call({ toolName: 'bash', input: { command: oldEncoded } }).block, true)
  assert.deepEqual(await pi.private_fill.execute('fill', { ...fillArgs, fields: [{ item: placeholder, selector: '#pp' }] }), result)
  const masked = pi.tool_result({
    content: [{ type: 'text', text: '1234 5678 9012 3456' }],
    details: { echoed: value },
    structuredContent: { card: value },
  })
  assert.deepEqual(masked, {
    content: [{ type: 'text', text: placeholder }],
    details: { echoed: placeholder },
    structuredContent: { card: placeholder },
  })
})

test('typed input is masked, and tool results preserve masked details and structured content', () => {
  const pi = handlers()
  const input = pi.input({ text: 'Use ' + anthropic })
  assert.equal(input.action, 'transform')
  assert.match(input.text, /^Use \[secret:anthropic:[a-f0-9]{8}\]$/)
  const masked = pi.tool_result({
    content: [{ type: 'text', text: uuid }],
    details: { echoed: anthropic },
    structuredContent: { exaApiKey: uuid },
  })
  assert.equal(masked.details.echoed, input.text.slice(4))
  assert.equal(masked.content[0].text, masked.structuredContent.exaApiKey)
  assert.match(masked.structuredContent.exaApiKey, /^\[secret:keyed:[a-f0-9]{8}\]$/)
})

test('tool calls restore in place and block unknown references without changing input', () => {
  const pi = handlers()
  const placeholder = pi.input({ text: anthropic }).text
  const unknown = '[secret:anthropic:00000000]'
  const input = { args: [placeholder, unknown] }
  assert.deepEqual(unmaskDeep(input, new Map()).unknown, [placeholder, unknown])
  assert.match(pi.tool_call({ toolName: 'bash', input }).reason, /Re-read its source/)
  assert.deepEqual(input, { args: [placeholder, unknown] })
  input.args.pop()
  assert.equal(pi.tool_call({ toolName: 'bash', input }), undefined)
  assert.deepEqual(input, { args: [anthropic] })
})

test('placeholders stay in tools that leave the machine and in commands that publish', (t) => {
  const { home, cwd, config } = sessionFiles(t)
  const mailClient = 'hima' + 'laya'
  writeFileSync(config, JSON.stringify({ publishCommands: [' ' + mailClient + ' ', 'post.tool'] }))
  const pi = handlers({ home, privates: new Map() })
  pi.session_start({}, { cwd })
  writeFileSync(config, '{}')
  const placeholder = pi.input({ text: anthropic }).text
  const outbound = [
    ['mcp__t3-code__delegate_task', { task: 'use ' + placeholder }],
    ['fetch_content', { url: 'https://example.com/?key=' + placeholder }],
    ['bash', { command: 'gh issue create --body "key ' + placeholder + '"' }],
    ['bash', { command: '\\gh issue create --body "' + placeholder + '"' }],
    ['bash', { command: 'git -C repo commit -m "add ' + placeholder + '"' }],
    ['bash', { command: `'git' "commit" -m "${placeholder}"` }],
    ['bash', { command: mailClient + ' message send <<< "' + placeholder + '"' }],
    ['bash', { command: 'command /bin/post.tool ' + placeholder }],
    ...['glab', 'git tag', 'git notes', 'osascript', 'sendmail', 'mail'].map((command) =>
      ['bash', { command: command + ' "' + placeholder + '"' }]),
  ]
  for (const [toolName, input] of outbound) {
    const before = JSON.stringify(input)
    assert.equal(pi.tool_call({ toolName, input }), undefined, toolName)
    assert.equal(JSON.stringify(input), before, toolName)
  }
  for (const toolName of ['bash', 'write', 'edit', 'read', 'grep', 'find', 'ls']) {
    const input = { command: 'curl -H "x-api-key: ' + placeholder + '" https://api.example.com/mail' }
    pi.tool_call({ toolName, input })
    assert.ok(input.command.includes(anthropic), toolName)
  }
  const input = { command: 'postXtool ' + placeholder }
  pi.tool_call({ toolName: 'bash', input })
  assert.equal(input.command, 'postXtool ' + anthropic)

  pi.session_start({}, { cwd })
  const next = { command: mailClient + ' ' + placeholder }
  pi.tool_call({ toolName: 'bash', input: next })
  assert.equal(next.command, mailClient + ' ' + anthropic)
})

test('base64 copies of a known credential are masked at any byte offset and restore exactly', () => {
  const pi = handlers()
  pi.input({ text: anthropic })
  for (const prefix of ['', 'x', 'u:', 'us:', 'user:']) {
    for (const encoded of [Buffer.from(prefix + anthropic).toString('base64'), Buffer.from(prefix + anthropic).toString('base64url')]) {
      const masked = pi.tool_result({ content: [{ type: 'text', text: 'auth ' + encoded }] }).content[0].text
      assert.ok(!masked.includes(encoded.slice(-20, -4)), prefix + ' ' + masked)
      assert.match(masked, /\[secret:known:[a-f0-9]{8}\]/)
      const input = { command: 'echo ' + masked }
      pi.tool_call({ toolName: 'bash', input })
      assert.equal(input.command, 'echo auth ' + encoded)
    }
  }
  const short = 'Ab3dEf6hIj9k'
  const vault = new Map()
  loadKnownValues(vault, join(tmpdir(), 'pi-mask-missing'), [], undefined, { SHORT_TOKEN: short })
  for (const prefix of ['', 'x', 'xy']) {
    const encoded = Buffer.from(prefix + short + '!').toString('base64')
    const masked = maskText(encoded, vault)
    assert.match(masked, /\[secret:known:[a-f0-9]{8}\]/, prefix)
    assert.equal(unmaskDeep(masked, vault).value, encoded)
  }
  assert.equal(pi.tool_call({ toolName: 'bash', input: { command: 'gh issue create --body "' + withheld + '"' } }).block, true)
  const plain = 'sha512-' + Buffer.from('not a credential at all, just bytes').toString('base64')
  assert.equal(pi.tool_result({ content: [{ type: 'text', text: plain }] }).content[0].text, plain)
})

test('history and finalized assistant messages are masked without editing signed thinking', () => {
  const pi = handlers()
  const thinking = { type: 'thinking', thinking: anthropic, thinkingSignature: 'signed' }
  const messages = [
    { role: 'user', content: [{ type: 'text', text: anthropic }] },
    { role: 'toolResult', content: [{ type: 'text', text: anthropic }] },
    { role: 'assistant', content: [
      thinking,
      { type: 'text', text: anthropic },
      { type: 'toolCall', name: 'write', arguments: { content: anthropic } },
    ] },
  ]
  const result = pi.context({ messages }).messages
  assert.equal(result[2].content[0], thinking)
  assert.equal(messages[2].content[2].arguments.content, anthropic)
  const placeholder = result[0].content[0].text
  assert.match(placeholder, /^\[secret:anthropic:[a-f0-9]{8}\]$/)
  assert.equal(result[1].content[0].text, placeholder)
  assert.equal(result[2].content[1].text, placeholder)
  assert.equal(result[2].content[2].arguments.content, placeholder)
  assert.deepEqual(pi.message_end({ message: messages[2] }).message, result[2])
  assert.equal(pi.context({ messages: result }).messages[2], result[2])
})

test('system messages and compaction inputs are masked without modifying old entries', () => {
  const pi = handlers()
  const original = { role: 'user', content: anthropic }
  const system = { role: 'system', content: anthropic, sections: { config: '"exaApiKey": "' + uuid + '"' } }
  const masked = pi.context_with_system({ messages: [system, original] }).messages[0]
  assert.doesNotMatch(JSON.stringify(masked), new RegExp(anthropic + '|' + uuid))
  const preparation = { messagesToSummarize: [original], turnPrefixMessages: [original], previousSummary: anthropic }
  pi.session_before_compact({ preparation })
  assert.doesNotMatch(JSON.stringify(preparation), new RegExp(anthropic))
  assert.equal(original.content, anthropic)
  assert.deepEqual(pi.session_before_compact({ preparation, customInstructions: anthropic }), { cancel: true })
  const entry = { type: 'message', message: original }
  const branch = { userWantsSummary: true, entriesToSummarize: [entry], customInstructions: anthropic }
  const { customInstructions } = pi.session_before_tree({ preparation: branch })
  assert.doesNotMatch(JSON.stringify(branch.entriesToSummarize) + customInstructions, new RegExp(anthropic))
  assert.equal(entry.message.content, anthropic)
})

test('provider payloads mask forced prompt text and retain signed thinking and images', () => {
  const pi = handlers()
  const thinking = { type: 'thinking', thinking: anthropic, signature: 'signed' }
  const reasoning = { type: 'reasoning', encrypted_content: anthropic }
  const image = { type: 'input_image', image_url: 'data:image/png;base64,' + anthropic }
  const anthropicPayload = { system: [{ type: 'text', text: anthropic }], messages: [{ role: 'assistant', content: [thinking] }] }
  const openaiPayload = { instructions: anthropic, input: [reasoning, image] }
  const a = pi.before_provider_request({ payload: anthropicPayload })
  const o = pi.before_provider_request({ payload: openaiPayload })
  assert.match(a.system[0].text, /^\[secret:anthropic:[a-f0-9]{8}\]$/)
  assert.equal(o.instructions, a.system[0].text)
  assert.equal(a.messages[0].content[0], thinking)
  assert.equal(o.input[0], reasoning)
  assert.equal(o.input[1], image)
  const broken = { get system() { throw new Error(anthropic) } }
  assert.deepEqual(pi.before_provider_request({ payload: broken }), {})
})

test('review fixes: empty URL user, Basic auth, cut-off private key', () => {
  const vault = new Map()
  assert.match(maskText('redis://:' + fake + '@cache:6379', vault), /^redis:\/\/:\[secret:url-password:[0-9a-f]{8}\]@cache:6379$/)
  assert.match(maskText('Authorization: Basic dXNlcjpodW50ZXI=', vault), /^Authorization: Basic \[secret:basic-auth:[0-9a-f]{8}\]$/)
  assert.equal(maskText('Basic information about it', vault), 'Basic information about it')
  const cut = 'key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA'
  assert.match(maskText(cut, vault), /^key:\n\[secret:private-key:[0-9a-f]{8}\]$/)
})

test('long identifiers scan in linear time', () => {
  const words = Array.from({ length: 8000 }, (_, i) => 'token' + i).join('-')
  const start = performance.now()
  assert.equal(maskText(words + ' = x', new Map()), words + ' = x')
  assert.ok(performance.now() - start < 500, 'took ' + Math.round(performance.now() - start) + 'ms')
})

test('a secret labelled in tool output is masked in the command of the same message', () => {
  const pi = handlers()
  const message = { role: 'bashExecution', command: 'use ' + uuid, output: '"apiKey": "' + uuid + '"' }
  const { message: masked } = pi.message_end({ message })
  assert.ok(!JSON.stringify(masked).includes(uuid))
})

test('the hash key file makes placeholders stable across processes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'keyguard-'))
  try {
    const file = join(dir, 'key')
    useHashKeyFile(file)
    const first = maskText(anthropic, new Map())
    useHashKeyFile(file)
    assert.equal(maskText(anthropic, new Map()), first)
  } finally {
    rmSync(dir, { recursive: true })
  }
})

test('second review fixes: chained names, odd schemes, empty key file', () => {
  const vault = new Map()
  assert.match(maskText('--set=api_key=' + uuid, vault), /^--set=api_key=\[secret:keyed:[0-9a-f]{8}\]$/)
  assert.match(maskText('-postgres://u:' + fake + '@h', vault), /^-postgres:\/\/u:\[secret:url-password:[0-9a-f]{8}\]@h$/)
  const dir = mkdtempSync(join(tmpdir(), 'keyguard-'))
  try {
    const file = join(dir, 'key')
    writeFileSync(file, '')
    const before = maskText(anthropic, new Map())
    useHashKeyFile(file)
    assert.equal(maskText(anthropic, new Map()), before)
  } finally {
    rmSync(dir, { recursive: true })
  }
})

test('review fixes, Nov 24: wider separators, fake placeholders, cut errors, op reads, broken file', async () => {
  const privates = new Map([['passport', passport]])
  const vault = new Map()
  for (const variant of ['AB 12\r\n3456', 'AB&nbsp;123456', 'AB - 123 456', 'AB/123/456']) {
    assert.equal(maskText('x ' + variant + ' y', vault, privates), 'x ' + privatePassport + ' y', variant)
  }
  // Placeholder-shaped text protects only a known name, never a value inside it.
  assert.equal(maskText('[private: ' + passport + ']', vault, privates), '[private: ' + privatePassport + ']')
  assert.equal(maskText('[private:other] ' + passport, vault, privates), '[private:other] ' + privatePassport)

  const pi = handlers({
    privates: new Map(privates),
    runEgo: async () => { throw Object.assign(new Error('x'), { stderr: 'log ' + 'z'.repeat(500) + ' ' + passport + ' tail' }) },
  })
  const failed = await pi.private_fill.execute('fill', fillArgs)
  assert.ok(!/\b[0-9]{3,}/.test(failed.content[0].text.replace(privatePassport, '')), failed.content[0].text)
  assert.ok(failed.content[0].text.includes(privatePassport))

  for (const command of ['op read op://Personal/Visa/ccnum', 'X=$(op item get abc --reveal)', 'op run -- env', 'op inject -i t']) {
    assert.equal(pi.tool_call({ toolName: 'bash', input: { command } })?.block, true, command)
  }
  assert.equal(pi.tool_call({ toolName: 'bash', input: { command: 'op vault list' } }), undefined)
  assert.equal(pi.tool_call({ toolName: 'bash', input: { command: 'git log --oneline' } }), undefined)

  const home = mkdtempSync(join(tmpdir(), 'pi-mask-broken-'))
  try {
    mkdirSync(join(home, '.pi', 'agent'), { recursive: true })
    writeFileSync(join(home, '.pi', 'agent', 'private-values.json'), '{ broken')
    const notes = []
    handlers({ home, privates: new Map() }).session_start({}, { ui: { notify: (text, level) => notes.push([level, text]) } })
    assert.equal(notes.length, 1)
    assert.equal(notes[0][0], 'error')
    rmSync(join(home, '.pi', 'agent', 'private-values.json'))
    notes.length = 0
    handlers({ home, privates: new Map() }).session_start({}, { ui: { notify: (text, level) => notes.push([level, text]) } })
    assert.equal(notes.length, 0, 'a missing file is normal')
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})

test('maskForModel masks credentials and private values for other extensions', () => {
  const home = mkdtempSync(join(tmpdir(), 'pi-mask-for-model-'))
  const saved = process[Symbol.for('pi.keyguard.mask')]
  try {
    delete process[Symbol.for('pi.keyguard.mask')]
    mkdirSync(join(home, '.pi', 'agent'), { recursive: true })
    writeFileSync(join(home, '.pi', 'agent', 'private-values.json'), JSON.stringify({ passport }))
    const out = maskForModel('send ' + anthropic + ' and AB-123-456', join(home, '.pi', 'agent'))
    assert.match(out, /^send \[secret:anthropic:[0-9a-f]{8}\] and \[private:passport\]$/)
  } finally {
    if (saved) process[Symbol.for('pi.keyguard.mask')] = saved
    rmSync(home, { recursive: true, force: true })
  }
})

test('Hugging Face, npm and SendGrid tokens are masked bare', () => {
  const vault = new Map()
  const tokens = {
    huggingface: 'hf_' + 'aBcDeFgHiJ'.repeat(3) + 'kLmN',
    npm: 'npm_' + 'a1B2c3D4e5'.repeat(3) + 'f6G7h8',
    sendgrid: 'SG.' + 'aB3_dE6-gH9'.repeat(2) + '.' + 'k1L2m3N4o5'.repeat(4) + 'p6Q',
  }
  for (const [kind, token] of Object.entries(tokens)) {
    assert.match(maskText('token ' + token + ' end', vault), new RegExp('^token \\[secret:' + kind + ':[a-f0-9]{8}\\] end$'), kind)
  }
  assert.equal(maskText('hf_hub_download and npm_config_cache', vault), 'hf_hub_download and npm_config_cache')
})
