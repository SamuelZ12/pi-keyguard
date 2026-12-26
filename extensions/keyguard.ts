// Keep credentials out of Pi's transcript before it can be sent or compacted.
// Tools restore credentials from a local vault. Only private_fill resolves identifiers.
import { execFile } from 'node:child_process'
import { createHmac, randomBytes } from 'node:crypto'
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'

const WITHHELD = '[keyguard failed: content withheld]'
const TOOL_GUIDANCE = "When a tool needs a credential shown as a [secret:kind:hash] placeholder, pass the complete placeholder unchanged in the tool arguments. Pi restores the credential locally before executing the tool. [private:name] placeholders stand for named private identifiers; type them into forms only with private_fill."
const SECRET_PLACEHOLDER = /\[secret:[a-z-]+:[0-9a-f]{8}\]/g
const PRIVATE_PLACEHOLDER = /\[private:[^\[\]\r\n]+\]/g
const PRIVATE_NAME = /^[\w./:@-]+$/
const OP_PATH = /^[^/\[\]\r\n]+\/[^/\[\]\r\n]+\/[^/\[\]\r\n]+$/
// Up to three separators between characters: spaces, line breaks, dashes, dots, slashes, NBSP, zero-width, &nbsp;.
const PRIVATE_SEPARATOR_CHARACTER = /[\s\-._\/\u00a0\u200b-\u200d\u2060\ufeff]/u
const PRIVATE_SEPARATOR_UNIT = '(?:' + PRIVATE_SEPARATOR_CHARACTER.source + '|&nbsp;|&#160;)'
const PRIVATE_SEPARATOR = PRIVATE_SEPARATOR_UNIT + '{0,3}'
// Any run of separators. V8 unrolls `{0,3}`, so the exact pattern of a 32-character value costs
// about 20 ms on first use; this one costs 0.2 ms and matches wherever the exact one does.
const PRIVATE_SEPARATOR_RUN = PRIVATE_SEPARATOR_UNIT + '*'
const PRIVATE_CALL_BLOCKED = "Private values can't be passed to tools. Use the private_fill tool to type one into a form field."
const IMAGE_WITHHELD = '[image withheld: a private value was filled in this Pi process]'
const PRIVATE_STATE = Symbol.for('pi.keyguard.private-state')
const MASKER = Symbol.for('pi.keyguard.mask')
const OP_READ_COMMAND = /\bop\s+(?:read|inject|run|item\s+get|document\s+get)\b/
const OP_BLOCKED = '1Password reads in shell commands are blocked: their output would reach the model unmasked. Use private_fill with an op:// reference.'
const privatePatternCache = new WeakMap()
// Credentials go back only into tools that run on this machine. Other tools (delegated
// agents, MCP, web) and commands that publish or send keep the placeholder.
const RESTORE_TOOLS = new Set(['bash', 'read', 'write', 'edit', 'grep', 'find', 'ls'])
const PUBLISH_COMMANDS = ['gh', 'glab', 'osascript', 'sendmail', 'mail']
const GIT_PUBLISH = /\bgit["']?\s+(?:\S+\s+)*?["']?(?:commit|tag|notes)\b/
const DEFAULT_CONFIG = { envFiles: [], envDirs: [], publishCommands: [] }
// Base64 copies of a credential, for each byte offset it may start at inside a longer blob.
const encodedForms = new Map()
const encodedSource = new Map()
const SECRET_NAME = /api[_-]?key|secret|token|password|passwd|pwd|credential|authorization|access_key|refresh/i
const KEYED_VALUE = /(?=[\w+/=-]*\d)(?=[\w+/=-]*[A-Za-z])([\w+/=-]{16,})(?![\w+/.=-])/.source

const RULES = [
  { kind: 'private-key', re: /-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?-----END \1-----/g },
  // A read cut off before the footer: mask the base64 lines that follow the header.
  { kind: 'private-key', re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=]{16,})+/g },
  { kind: 'anthropic', re: /(?<![\w-])sk-ant-[\w-]{16,}/g },
  { kind: 'openai', re: /(?<![\w-])(?:sk-proj-|sk-(?!ant-|proj-))[\w-]{16,}/g },
  { kind: 'github', re: /(?<!\w)(?:gh[pousr]_|github_pat_)\w{16,}/g },
  { kind: 'aws', re: /(?<!\w)(?:AKIA|ASIA)[A-Z0-9]{16}(?!\w)/g },
  { kind: 'google', re: /(?<![\w-])AIza[\w-]{35}(?![\w-])/g },
  { kind: 'slack', re: /(?<![\w-])xox[abposr]-[\w-]{16,}/g },
  { kind: 'stripe', re: /(?<!\w)(?:sk_live_|rk_live_|sk_test_)[A-Za-z0-9]{16,}(?!\w)/g },
  // Shapes from the gitleaks rules huggingface-access-token, npm-access-token and sendgrid-api-token.
  { kind: 'huggingface', re: /(?<![\w-])hf_[A-Za-z]{34}(?![\w-])/g },
  { kind: 'npm', re: /(?<![\w-])npm_[A-Za-z0-9]{36}(?![\w-])/g },
  { kind: 'sendgrid', re: /(?<![\w.-])SG\.[\w-]{22}\.[\w-]{43}(?![\w-])/g },
  // Only AQ. and bb_ keys hold - or _ after the prefix, so names like
  // fc-worker-7d9f or gsk_model_v2 stay readable.
  {
    kind: 'vendor',
    re: /(?<![\w.-])(?:(?:AQ\.|bb_(?:live|test)_)(?=[\w-]*\d)(?=[\w-]*[A-Za-z])[\w-]{16,}|(?:fc-|tvly-(?:dev-|prod-)?|pplx-|gsk_|xai-|sbp_|sb_secret_|apify_api_)(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{16,})(?![\w-])/g,
  },
  { kind: 'jwt', re: /(?<![\w.-])eyJ[\w-]+\.[\w-]+\.[\w-]+(?![\w-]|\.[\w-])/g },
  { kind: 'url-password', re: /(?<![a-z0-9+.-])[a-z0-9+.-]+:\/\/[^:/?#@\s"'<>\\]*:([^/?#@\s"'<>\\[\]]+)@/dgi, group: 1 },
  { kind: 'basic-auth', re: /authorization["']?[ \t]*[:=][ \t]*["']?Basic[ \t]+([A-Za-z0-9+/]{4,}={0,2})/dgi, group: 1 },
  // The key is one whole [\w-]+ token, checked against SECRET_NAME in code.
  // Matching the name inside the regex backtracks quadratically on long identifiers.
  {
    kind: 'keyed',
    re: new RegExp('(?<![\\w-])([\\w-]+)["\']?[ \\t]*[:=][ \\t]*["\']?(?:Bearer[ \\t]+)?' + KEYED_VALUE, 'dgi'),
    group: 2,
    key: 1,
  },
]

// Placeholders hash with a per-machine key so a weak password can't be guessed from a transcript.
let hashKey = randomBytes(32)
export function useHashKeyFile(path) {
  try {
    const saved = readFileSync(path)
    if (saved.length >= 32) hashKey = saved
  } catch {
    writeFileSync(path, hashKey, { mode: 0o600, flag: 'wx' })
  }
}

function remember(value, kind, vault) {
  const digest = createHmac('sha256', hashKey).update(value).digest('hex').slice(0, 8)
  const placeholder = '[secret:' + kind + ':' + digest + ']'
  if (vault.has(placeholder) && vault.get(placeholder) !== value) throw new Error('Secret placeholder collision')
  vault.set(placeholder, value)
  return placeholder
}

// Yields the pattern of each private value that `text` might hold.
function* privatePatterns(privates, text) {
  if (!privates?.size) return
  let cache = privatePatternCache.get(privates)
  if (!cache) privatePatternCache.set(privates, cache = new Map())
  for (const [name, value] of privates) {
    let entry = cache.get(name)
    if (entry?.value !== value) {
      const characters = [...value.replace(/[\s.\-]/g, '')]
      const escaped = (list) => list.map((character) => character.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      // Separator characters in the value are left out: next to a run that also matches them,
      // a long line of dashes or slashes would backtrack for a long time. A value with `&` could
      // do the same against a line of entities, so it gets no loose pattern.
      const solid = characters.filter((character) => !PRIVATE_SEPARATOR_CHARACTER.test(character))
      entry = characters.length < 6 ? { value, re: null } : {
        value,
        re: new RegExp(escaped(characters).join(PRIVATE_SEPARATOR), 'giu'),
        loose: value.includes('&') ? null : new RegExp(escaped(solid).join(PRIVATE_SEPARATOR_RUN), 'iu'),
      }
      cache.set(name, entry)
    }
    if (entry.re && (!entry.loose || entry.loose.test(text))) yield [name, entry.re]
  }
}

function hasPrivateValue(text, privates) {
  for (const [, re] of privatePatterns(privates, text)) {
    re.lastIndex = 0
    if (re.test(text)) return true
  }
  return false
}

// Keep the whole overlap masked. A private match must never go into the vault.
function mergeMatches(matches) {
  const merged = []
  for (const match of matches.sort((a, b) => a.start - b.start || b.end - a.end)) {
    const previous = merged.at(-1)
    if (previous && match.start < previous.end) {
      previous.end = Math.max(previous.end, match.end)
      previous.placeholder ??= match.placeholder
    } else merged.push({ ...match })
  }
  return merged
}

export function maskText(text, vault, privates) {
  try {
    // Only placeholders that name a stored value are protected; `[private: <value>]` is still masked.
    const protectedSpans = [...text.matchAll(SECRET_PLACEHOLDER),
      ...[...text.matchAll(PRIVATE_PLACEHOLDER)].filter((match) => privates?.has(match[0].slice(9, -1)))]
      .map((match) => [match.index, match.index + match[0].length])
    const matches = []
    const existing = new Map()
    for (const [placeholder, value] of vault) existing.set(value, placeholder)

    const add = (start, end, kind, placeholder) => {
      if (!protectedSpans.some(([left, right]) => start < right && end > left)) {
        matches.push({ start, end, kind, placeholder })
      }
    }
    for (const [name, re] of privatePatterns(privates, text)) {
      re.lastIndex = 0
      for (const match of text.matchAll(re)) {
        add(match.index, match.index + match[0].length, undefined, '[private:' + name + ']')
      }
    }
    for (const { kind, re, group, key } of RULES) {
      re.lastIndex = 0
      for (let match; (match = re.exec(text)); ) {
        // A rejected name must not consume the text after it: `name=api_key=…` holds a secret.
        if (key && !SECRET_NAME.test(match[key])) {
          re.lastIndex = match.indices[key][1]
          continue
        }
        const [start, end] = group ? match.indices[group] : [match.index, match.index + match[0].length]
        add(start, end, kind)
      }
    }
    for (const { start, end, kind, placeholder } of mergeMatches([...matches])) {
      if (placeholder) continue
      const value = text.slice(start, end)
      if (!existing.has(value)) existing.set(value, remember(value, kind, vault))
    }
    for (const value of [...existing.keys()]) {
      if (value.length < 12) continue
      for (const form of [value, ...base64Forms(value)]) {
        for (let start = text.indexOf(form); start !== -1; start = text.indexOf(form, start + form.length)) {
          add(start, start + form.length, 'known')
        }
      }
    }

    let output = ''
    let cursor = 0
    for (const { start, end, kind, placeholder } of mergeMatches(matches)) {
      const value = text.slice(start, end)
      output += text.slice(cursor, start) + (placeholder ?? existing.get(value) ?? remember(value, kind, vault))
      cursor = end
    }
    return output + text.slice(cursor)
  } catch {
    return WITHHELD
  }
}

// The part of the base64 text that depends only on the value's bytes, so it
// matches wherever the value sits inside a longer encoded string (`user:key`).
function base64Forms(value) {
  if (encodedSource.has(value)) return []
  let forms = encodedForms.get(value)
  if (!forms) {
    forms = []
    for (const offset of [0, 1, 2]) {
      const bytes = Buffer.concat([Buffer.alloc(offset), Buffer.from(value)])
      const core = bytes.toString('base64').slice(Math.ceil(offset * 8 / 6), Math.floor(bytes.length * 8 / 6))
      for (const form of [core, core.replaceAll('+', '-').replaceAll('/', '_')]) {
        if (form.length >= 12 && !forms.includes(form)) forms.push(form)
      }
    }
    for (const form of forms) encodedSource.set(form, value)
    encodedForms.set(value, forms)
  }
  return forms
}

function walkStrings(value, visit, key, skip) {
  if (skip?.(value, key)) return value
  if (typeof value === 'string') return visit(value, key)
  if (Array.isArray(value)) {
    const mapped = value.map((item) => walkStrings(item, visit, undefined, skip))
    return mapped.some((item, index) => !Object.is(item, value[index])) ? mapped : value
  }
  if (value && typeof value === 'object') {
    const entries = Object.entries(value)
    const mapped = entries.map(([key, item]) => [key, walkStrings(item, visit, key, skip)])
    return mapped.some(([, item], index) => !Object.is(item, entries[index][1])) ? Object.fromEntries(mapped) : value
  }
  return value
}

export function maskDeep(value, vault, skip, privates) {
  try {
    const visit = (text, key) => {
      // Supply the key context for structured JSON, using the same rule as printed JSON.
      if (key && SECRET_NAME.test(key)) {
        const prefix = JSON.stringify(key) + ': "'
        const masked = maskText(prefix + text + '"', vault, privates)
        return masked.startsWith(prefix) ? masked.slice(prefix.length, -1) : WITHHELD
      }
      return maskText(text, vault, privates)
    }
    const size = vault.size
    const masked = walkStrings(value, visit, undefined, skip)
    // A credential may be declared in a later field and repeated in an earlier one.
    return vault.size === size ? masked : walkStrings(masked, (text) => maskText(text, vault, privates), undefined, skip)
  } catch {
    return WITHHELD
  }
}

export function unmaskDeep(value, vault) {
  const unknown = new Set()
  const resolved = walkStrings(value, (text) => {
    if (text.includes(WITHHELD)) throw new Error(WITHHELD)
    return text.replace(SECRET_PLACEHOLDER, (placeholder) => {
      if (vault.has(placeholder)) return vault.get(placeholder)
      unknown.add(placeholder)
      return placeholder
    })
  })
  return { value: resolved, unknown: [...unknown] }
}

function maskContent(content, vault, privates) {
  if (typeof content === 'string') return maskText(content, vault, privates)
  try {
    const maskBlock = (block) => {
      if (block.type === 'text') {
        const text = maskText(block.text, vault, privates)
        return text === block.text ? block : { ...block, text }
      }
      if (block.type !== 'toolCall') return block
      const args = maskDeep(block.arguments, vault, undefined, privates)
      const error = args === WITHHELD ? WITHHELD : block.argumentsError
      const argumentsError = error === undefined ? undefined : maskText(error, vault, privates)
      if (args === block.arguments && argumentsError === block.argumentsError) return block
      return { ...block, arguments: args === WITHHELD ? {} : args, argumentsError }
    }
    const size = vault.size
    const first = content.map(maskBlock)
    const masked = vault.size === size ? first : first.map(maskBlock)
    return masked.some((block, index) => block !== content[index]) ? masked : content
  } catch {
    return [{ type: 'text', text: WITHHELD }]
  }
}

function maskMessage(message, vault, privates) {
  const patch = {}
  const set = (key, value) => {
    if (message[key] !== value) patch[key] = value
  }
  for (const key of ['details', 'structuredContent', 'sections', 'toolsAdded']) {
    if (message[key] !== undefined) {
      const result = maskDeep(message[key], vault, undefined, privates)
      set(key, result === WITHHELD && (key === 'sections' || key === 'toolsAdded') ? undefined : result)
    }
  }
  if (message.content !== undefined) set('content', maskContent(message.content, vault, privates))
  for (const key of ['summary', 'command', 'output', 'fullOutputPath', 'errorMessage']) {
    if (typeof message[key] === 'string') set(key, maskText(message[key], vault, privates))
  }
  return Object.keys(patch).length ? { ...message, ...patch } : message
}

function expandHome(path, home) {
  if (path === '~') return home
  return path.startsWith('~/') ? join(home, path.slice(2)) : path
}

function getAgentDir() {
  const home = homedir()
  const override = process.env.PI_CODING_AGENT_DIR
  return override ? expandHome(override, home) : join(home, '.pi', 'agent')
}

// Each list is checked on its own, so one bad entry doesn't drop the others.
function loadConfig(agentDir, ctx) {
  let config
  try {
    config = JSON.parse(readFileSync(join(agentDir, 'keyguard.json'), 'utf8').replace(/^\uFEFF/, ''))
  } catch (error) {
    if (error.code !== 'ENOENT') ctx?.ui?.notify?.('keyguard: keyguard.json is unreadable or not JSON. Using defaults.', 'error')
    return DEFAULT_CONFIG
  }
  const isObject = config && typeof config === 'object' && !Array.isArray(config)
  const settings = {}
  const invalid = []
  for (const key of Object.keys(DEFAULT_CONFIG)) {
    const value = isObject ? config[key] ?? [] : []
    if (Array.isArray(value) && value.every((item) => typeof item === 'string' && item.trim())) settings[key] = value
    else {
      settings[key] = DEFAULT_CONFIG[key]
      invalid.push(key)
    }
  }
  if (!isObject) ctx?.ui?.notify?.('keyguard: keyguard.json is not a JSON object. Using defaults.', 'error')
  else if (invalid.length) ctx?.ui?.notify?.('keyguard: ' + invalid.join(', ') + ' in keyguard.json must be lists of non-empty strings. Using the default for those.', 'error')
  return settings
}

function listDir(dir) {
  try {
    return readdirSync(dir, { withFileTypes: true })
  } catch {
    return []
  }
}

function projectEnvFiles(dir) {
  return listDir(dir)
    .map((entry) => entry.name)
    .filter((name) => /^\.env(?:rc|\..+)?$/.test(name) && !name.endsWith('.example'))
    .map((name) => join(dir, name))
}

function envFiles({ envFiles, envDirs }, cwd, home) {
  const localPath = (path) => resolve(cwd, expandHome(path, home))
  const files = [...projectEnvFiles(cwd), ...envFiles.map(localPath)]
  for (const dir of envDirs.map(localPath)) {
    for (const entry of listDir(dir)) {
      if (entry.isDirectory() || entry.isSymbolicLink()) files.push(...projectEnvFiles(join(dir, entry.name)))
    }
  }
  return files
}

function publishPattern(commands) {
  const names = [...PUBLISH_COMMANDS, ...commands].map((name) => name.trim().replace(/[.*+?^|()[\]{}\\]/g, '\\$&'))
  const separator = /[\s\\;&|()<>"'`]/.source
  const pathPrefix = /(?:[^\s\\;&|()<>"'`:/]*\/)*?/.source
  return new RegExp('(?:^|' + separator + ')' + pathPrefix + '(?:' + names.join('|') + ')(?=$|' + separator + ')')
}

// .env names: the shared secret words, or a name ending in KEY, PAT, DSN or PASS.
const ENV_SECRET_NAME = /(?:^|_)(?:KEY|PAT|DSN|PASS)$/i
const ENV_LINE = /^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.-]*)[ \t]*=[ \t]*(?:"((?:\\.|[^"\\])*)"|'([^']*)'|`([^`]*)`|([^\s#]+))/gm
// Paths and plain URLs are not credentials; a URL password is caught by its own rule.
// A webhook URL is the credential itself. A base64 key can start with `/`, so
// a slash value counts as a path only when it doesn't look like a key.
const PLAIN_URL = /^[a-z][\w+.-]*:\/\/[^@\s]*$/i
const PATH_START = /^(?:\/|~\/|\.\/)/
const looksLikeKey = (value) => /^[A-Za-z0-9+/=]{20,}$/.test(value) && /\d/.test(value) && /[A-Z]/.test(value) && /[a-z]/.test(value)
// `apiKeyHeader` or `API_KEY_HEADER` names the header a key travels in, not the key.
const isHeaderName = (name, value) => /header(?:[_-]?name)?$/i.test(name) && /^[a-z]+(?:-[a-z]+)*$/i.test(value)
const isSecretEntry = (name, value) => !isHeaderName(name, value) && (/WEBHOOK/i.test(name)
  ? /^https?:\/\//i.test(value)
  : (SECRET_NAME.test(name) || ENV_SECRET_NAME.test(name)) && !PLAIN_URL.test(value) && !(PATH_START.test(value) && !looksLikeKey(value)))

export function loadKnownValues(vault, agentDir = getAgentDir(), files = projectEnvFiles(process.cwd()), privates, env = {}) {
  const add = (value) => {
    if (typeof value === 'string' && value.length >= 12 && !hasPrivateValue(value, privates)) remember(value, 'known', vault)
  }
  const addSecretField = (value, key) => {
    if (key && SECRET_NAME.test(key) && !isHeaderName(key, value)) add(value)
  }
  // Pi's own environment: `printenv` or `env` would otherwise print these bare.
  for (const [name, value] of Object.entries(env)) {
    if (isSecretEntry(name, value)) add(value)
  }
  for (const file of files) {
    try {
      if (!statSync(file).isFile()) continue
      const text = readFileSync(file, 'utf8').replace(/^\uFEFF/, '')
      if (file.endsWith('.json')) {
        walkStrings(JSON.parse(text), addSecretField)
        continue
      }
      for (const [, name, ...quoted] of text.matchAll(ENV_LINE)) {
        const value = quoted.find((group) => group !== undefined)
        if (isSecretEntry(name, value)) add(value)
      }
    } catch {
      // Missing or unreadable files are normal. Never report their contents.
    }
  }
  for (const filename of ['auth.json', 'web-search.json', 'models.json']) {
    try {
      const config = JSON.parse(readFileSync(join(agentDir, filename), 'utf8'))
      walkStrings(config, addSecretField)
      // Pi stores credentials under generic field names in typed auth records.
      if (filename === 'auth.json') {
        for (const credential of Object.values(config)) {
          if (credential?.type === 'api_key') add(credential.key)
          if (credential?.type === 'oauth') add(credential.access)
        }
      }
    } catch {
      // Config files are optional. Never report their contents or parser errors.
    }
  }
}

// { entries, broken }: broken is true when the file exists but can't be used, so nothing in it is masked.
function loadPrivateValues(agentDir) {
  let text
  try {
    text = readFileSync(join(agentDir, 'private-values.json'), 'utf8')
  } catch {
    return { entries: [], broken: false }
  }
  try {
    const values = JSON.parse(text)
    if (values && typeof values === 'object' && !Array.isArray(values)) {
      return { entries: Object.entries(values).filter(([name, value]) => PRIVATE_NAME.test(name) && typeof value === 'string' && value.length), broken: false }
    }
  } catch {}
  return { entries: [], broken: true }
}

// For other extensions that call a model themselves.
// Uses the live masker of this Pi process, or else credential rules plus the private-values file.
export function maskForModel(text, agentDir = getAgentDir()) {
  const live = process[MASKER]
  if (typeof live === 'function') return live(text)
  return maskText(text, new Map(), new Map(loadPrivateValues(agentDir).entries))
}

function runCommand(command, args, timeout, signal, input) {
  return new Promise((resolve, reject) => {
    const child = execFile(command, args, { timeout, signal, killSignal: 'SIGKILL' }, (error, stdout, stderr) => {
      if (error) reject(error)
      else resolve({ stdout, stderr })
    })
    if (input !== undefined) {
      child.stdin.on('error', () => {}) // The command can exit before it reads stdin.
      child.stdin.end(input)
    }
  })
}

async function runEgoScript(script, signal) {
  const run = async (command) => {
    const { stdout, stderr } = await runCommand(command, ['nodejs'], 60_000, signal, script)
    // Ego sends console.log output to stderr when stdin is piped.
    return stdout.trim() ? stdout : stderr
  }
  try {
    return await run('ego-browser')
  } catch (error) {
    if (error.code !== 'ENOENT') throw error
    return run(join(homedir(), '.local', 'bin', 'ego-browser'))
  }
}

async function readOp(ref, signal) {
  const { stdout } = await runCommand('op', ['read', '--no-newline', ref], 90_000, signal)
  return stdout
}

export default (pi, { privates: seed, home, runEgo = runEgoScript, opRead = readOp } = {}) => {
  const vault = new Map()
  const state = seed
    ? { values: seed, pending: 0, withholdImages: false }
    : (process[PRIVATE_STATE] ??= { values: new Map(), pending: 0, withholdImages: false })
  let privates = new Map(state.values)
  const agentDir = home === undefined ? getAgentDir() : join(home, '.pi', 'agent')
  let publish = publishPattern([])
  const forgetPrivateSecrets = () => {
    for (const [placeholder, value] of vault) {
      if (hasPrivateValue(value, privates) || hasPrivateValue(encodedSource.get(value) ?? '', privates)) vault.delete(placeholder)
    }
  }
  const mask = (text) => maskText(text, vault, privates)
  const masks = (messages) => {
    const size = vault.size
    const masked = messages.map((message) => maskMessage(message, vault, privates))
    return vault.size === size ? masked : masked.map((message) => maskMessage(message, vault, privates))
  }

  if (!seed) process[MASKER] = mask

  pi.on('session_start', (_event, ctx) => {
    try {
      useHashKeyFile(join(agentDir, 'keyguard.key'))
    } catch {
      // Keep the per-process key. Placeholders then change across restarts.
    }
    const config = loadConfig(agentDir, ctx)
    publish = publishPattern(config.publishCommands)
    const loaded = loadPrivateValues(agentDir)
    if (loaded.broken) ctx?.ui?.notify?.('keyguard: private-values.json is unreadable or not a JSON object, so identifiers in it are NOT masked.', 'error')
    privates = new Map([...loaded.entries, ...state.values])
    forgetPrivateSecrets()
    loadKnownValues(vault, agentDir, envFiles(config, ctx?.cwd ?? process.cwd(), home ?? homedir()), privates, process.env)
  })

  pi.registerTool({
    name: 'private_fill',
    label: 'Fill private value',
    // Loaded through tool_search: rarely used, and the [private:name] prompt line names it.
    exposure: 'deferred',
    description: "Ego Browser only. Use this for passport, ID, account and card numbers, and for logins. Put all fields visible on the page in one call. Never type them with bash or ego-browser scripts. Don't read field values back.",
    parameters: {
      type: 'object',
      properties: {
        fields: {
          type: 'array',
          minItems: 1,
          description: 'Fields to fill, in order',
          items: {
            type: 'object',
            properties: {
              item: { type: 'string', description: 'Private name, [private:name], or op://<vault>/<item>/<field> reference' },
              selector: { type: 'string', description: 'Ego selector for one input' },
            },
            required: ['item', 'selector'],
          },
        },
        space: { type: 'string', description: 'Ego TaskSpace ID or name' },
        page: { type: 'string', description: 'Ego page label (defaults to p1)' },
        origin: { type: 'string', description: 'Expected origin of the page, e.g. https://example.com' },
      },
      required: ['fields', 'space', 'origin'],
    },
    async execute(_id, { fields, space, page = 'p1', origin }, signal) {
      const fills = []
      // Ego can echo the script, where JSON escapes the value. mask() handles overlaps and formatting;
      // the last pass catches values too short for it, longest first.
      const hide = (text) => {
        const known = fills.toSorted((a, b) => b.value.length - a.value.length)
        const swap = (input, spell) => known.reduce((hidden, { name, value }) => hidden.replaceAll(spell(value), () => '[private:' + name + ']'), input)
        return swap(mask(swap(text, (value) => {
          const escaped = JSON.stringify(value).slice(1, -1)
          return escaped === value ? JSON.stringify(value) : escaped
        })), (value) => value)
      }
      const result = (text) => ({ content: [{ type: 'text', text: hide(text) }] })
      const url = URL.canParse(origin) ? new URL(origin) : undefined
      if (!url || url.origin !== origin || (url.protocol !== 'https:' &&
          !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
        return result('Private fill failed: an HTTPS origin or loopback HTTP origin is required.')
      }
      const invalid = fields.find(({ item }) => item.startsWith('op://') && !OP_PATH.test(item.slice('op://'.length)))
      if (invalid) return result('Private fill failed: invalid 1Password reference for ' + invalid.selector + '.')
      // Read every value before typing any, so a failed read leaves the form untouched.
      for (const { item, selector } of fields) {
        let name = item
        let value
        if (item.startsWith('op://')) {
          name = item.slice('op://'.length)
          try {
            value = await opRead(item, signal)
          } catch {
            return result('Private fill failed: could not read the value for ' + selector + ' from 1Password.')
          }
          if (value) {
            state.values.set(name, value)
            privates.set(name, value)
            forgetPrivateSecrets()
          }
        } else {
          if (item.startsWith('[private:') && item.endsWith(']')) name = item.slice(9, -1)
          value = privates.get(name)
        }
        if (!value) return result('Private fill failed: item unavailable for ' + selector + '.')
        fills.push({ name, value, selector })
      }

      const spaceId = /^[1-9]\d*$/.test(space) && Number.isSafeInteger(Number(space)) ? Number(space) : space
      const script = `
const task = await taskSpace(${JSON.stringify(spaceId)});
const page = task.page(${JSON.stringify(page)});
let actual;
let filled = 0;
const onOrigin = async () => (actual = new URL(await page.url()).origin) === ${JSON.stringify(origin)};
for (const [selector, value] of ${JSON.stringify(fills.map(({ selector, value }) => [selector, value]))}) {
  // Any fill can make the page navigate, so check before each.
  if (!await onOrigin()) break;
  // The first fill of a browser-autofilled field appends to it, so clear it first.
  await page.fill(selector, '');
  if (!await onOrigin()) break;
  await page.fill(selector, value);
  filled++;
}
console.log(JSON.stringify(actual === ${JSON.stringify(origin)} ? { ok: true } : { ok: false, reason: "origin", actual, filled }));
`
      state.pending++
      try {
        // Ego 0.6.5 prints notices and a task-space status line around script output; read the receipt line.
        const receipt = (await runEgo(script, signal)).split('\n').map(l => l.trim()).filter(l => l.startsWith('{')).pop()
        const output = JSON.parse(receipt ?? '')
        if (output.ok === false && output.reason === 'origin') {
          if (output.filled !== 0) state.withholdImages = true
          return result('Private fill failed: the page origin did not match.')
        }
        if (output.ok !== true) throw new Error('Missing fill receipt')
        state.withholdImages = true
        return result('Filled ' + fills.map(({ name, selector }) => selector + ' with [private:' + name + ']').join(', ') + ' on ' + origin + '.')
      } catch (error) {
        if (error?.code === 'ENOENT') return result('Private fill failed: Ego Browser is required (ego-browser was not found).')
        // An interrupted fill may have changed the field before the runner failed.
        state.withholdImages = true
        // Mask before cutting, so a cut can't leave part of a value unmasked.
        const detail = hide(String(error?.stderr || error?.message || '')).trim().slice(-400)
        return result('Private fill failed: Ego Browser did not confirm the fields were filled.' + (detail ? ' ' + detail : ''))
      } finally {
        state.pending--
      }
    },
  })

  pi.on('input', ({ text }) => {
    const masked = mask(text)
    if (masked !== text) return { action: 'transform', text: masked }
  })

  pi.on('tool_result', ({ content, details, structuredContent }) => {
    if ((state.withholdImages || state.pending) && Array.isArray(content)) {
      content = content.map((block) => block.type === 'image' ? { type: 'text', text: IMAGE_WITHHELD } : block)
    }
    const [masked] = masks([{ content, details, structuredContent }])
    return {
      content: masked.content,
      details: masked.details,
      ...(structuredContent === undefined ? {} : {
        structuredContent: masked.structuredContent === WITHHELD ? {} : masked.structuredContent,
      }),
    }
  })

  pi.on('message_end', ({ message }) => {
    try {
      const [masked] = masks([message])
      if (masked !== message) return { message: masked }
    } catch {
      return { message: { role: message.role, content: [{ type: 'text', text: WITHHELD }], timestamp: Date.now() } }
    }
  })
  pi.on('context', ({ messages }) => {
    try {
      return { messages: masks(messages) }
    } catch {
      return { messages: [{ role: 'user', content: WITHHELD, timestamp: Date.now() }] }
    }
  })
  pi.on('context_with_system', ({ messages }) => {
    try {
      return {
        messages: masks(messages).map((message, index) => {
          if (index !== 0 || message.role !== 'system') return message
          return { ...message, sections: { ...message.sections, 'keyguard': '\n\n' + TOOL_GUIDANCE } }
        }),
      }
    } catch {
      return { messages: [{ role: 'system', content: WITHHELD, timestamp: Date.now() }] }
    }
  })

  pi.on('before_provider_request', ({ payload }) => {
    // Pi can project an extension's forced system prompt after both context hooks.
    const masked = maskDeep(payload, vault, (value, key) =>
      ['thinking', 'redacted_thinking', 'reasoning', 'image', 'image_url', 'input_image', 'input_file'].includes(value?.type) ||
      ['reasoning_content', 'reasoning_text', 'reasoning'].includes(key), privates)
    return masked === WITHHELD ? {} : masked
  })

  pi.on('session_before_compact', ({ preparation, customInstructions }) => {
    try {
      // Discover across all inputs first, so a secret labelled in one is masked in the others.
      const summary = preparation.previousSummary
      const all = masks([...preparation.messagesToSummarize, ...preparation.turnPrefixMessages])
      if (summary !== undefined) mask(summary)
      const again = masks(all)
      preparation.messagesToSummarize = again.slice(0, preparation.messagesToSummarize.length)
      preparation.turnPrefixMessages = again.slice(preparation.messagesToSummarize.length)
      if (summary !== undefined) preparation.previousSummary = mask(summary)
      // Pi uses its original local copy of /compact instructions.
      if (customInstructions !== undefined && mask(customInstructions) !== customInstructions) {
        return { cancel: true }
      }
    } catch {
      return { cancel: true }
    }
  })

  pi.on('session_before_tree', ({ preparation }) => {
    if (!preparation.userWantsSummary) return
    try {
      // Pi passes the same array to the branch summarizer. Replace its entries without editing history.
      const entries = preparation.entriesToSummarize
      // Two passes, so a secret labelled in a later entry is masked in earlier ones.
      for (let pass = 0; pass < 2; pass++) {
        for (let index = 0; index < entries.length; index++) {
          const entry = entries[index]
          entries[index] = entry.type === 'message'
            ? { ...entry, message: maskMessage(entry.message, vault, privates) }
            : maskMessage(entry, vault, privates)
        }
      }
      if (preparation.customInstructions !== undefined) {
        return { customInstructions: mask(preparation.customInstructions) }
      }
    } catch {
      return { cancel: true }
    }
  })

  pi.on('tool_call', ({ input, toolName }) => {
    if (toolName === 'private_fill') return
    try {
      const named = [...(JSON.stringify(input) ?? '').matchAll(PRIVATE_PLACEHOLDER)]
      if (named.some(([placeholder]) => privates.has(placeholder.slice(9, -1)))) {
        return { block: true, reason: PRIVATE_CALL_BLOCKED }
      }
      if (toolName === 'bash' && OP_READ_COMMAND.test(String(input?.command ?? ''))) {
        return { block: true, reason: OP_BLOCKED }
      }
      if (JSON.stringify(input ?? null).includes(WITHHELD)) return { block: true, reason: WITHHELD }
      if (!RESTORE_TOOLS.has(toolName)) return
      if (toolName === 'bash') {
        const command = String(input?.command ?? '')
        if (publish.test(command) || GIT_PUBLISH.test(command)) return
      }
      const { value, unknown } = unmaskDeep(input, vault)
      if (unknown.length) {
        return { block: true, reason: 'Secret unavailable in this Pi process. Re-read its source and retry with the returned placeholder.' }
      }
      Object.assign(input, value)
    } catch {
      return { block: true, reason: WITHHELD }
    }
  })
}
