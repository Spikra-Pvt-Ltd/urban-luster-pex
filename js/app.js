// Passphrase lock for the report. The report data (data.enc.json) and the shared notes (a file in a
// private GitHub repo) are both encrypted with AES-256-GCM. The key comes from the passphrase through
// Argon2id, in this browser only: nothing readable is ever stored on GitHub or sent anywhere.
(() => {
  'use strict'
  const DATA_URL = 'data.enc.json'
  const SESSION_KEY = 'session'
  const enc = new TextEncoder()
  const dec = new TextDecoder()
  const $ = s => document.querySelector(s)

  const toB64 = bytes => { let s = ''; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s) }
  const fromB64 = str => Uint8Array.from(atob(str), c => c.charCodeAt(0))
  const normalize = text => text.trim().toLowerCase().replace(/\s+/g, ' ')

  async function deriveKey(passphrase, kdf) {
    if (kdf.name !== 'argon2id') throw new Error('Unknown key format.')
    const raw = await globalThis.hashwasm.argon2id({
      password: normalize(passphrase), salt: fromB64(kdf.salt), parallelism: kdf.parallelism,
      iterations: kdf.iterations, memorySize: kdf.memory, hashLength: 32, outputType: 'binary',
    })
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['encrypt', 'decrypt'])
  }
  async function decrypt(key, { iv, ct }) {
    const bytes = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(iv) }, key, fromB64(ct))
    return JSON.parse(dec.decode(bytes))
  }
  async function encrypt(key, value) {
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(value)))
    return { iv: toB64(iv), ct: toB64(ct) }
  }

  async function fetchBundle() {
    let res
    try { res = await fetch(`${DATA_URL}?t=${Date.now()}`, { cache: 'no-store' }) } catch { throw new Error("Couldn't load the report. Check your connection.") }
    if (!res.ok) throw new Error(`Couldn't load the report (error ${res.status}).`)
    return res.json()
  }

  // Shared notes: one encrypted file in a private repo, written through the GitHub API with a token
  // that can only touch that repo. Each save re-reads the file, merges, and writes with the file's
  // version (sha), so two people saving at once can't wipe each other's edits.
  function githubStore(cfg, key) {
    const url = `https://api.github.com/repos/${cfg.owner}/${cfg.repo}/contents/${cfg.path}`
    let etag = null
    let last = null
    const headers = extra => ({
      Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
      Authorization: `Bearer ${cfg.token}`, ...extra,
    })
    const problem = res => new Error(
      res.status === 401 ? 'Notes not saved: the GitHub token has expired or was revoked.'
        : res.status === 429 || (res.status === 403 && res.headers.get('x-ratelimit-remaining') === '0') ? 'GitHub is busy. Try again in a few minutes.'
          : res.status === 403 || res.status === 404 ? 'Notes not saved: the GitHub token has no access to the notes repo.'
            : `Notes not saved: GitHub error ${res.status}.`)
    async function call(input, init) {
      try { return await fetch(input, { cache: 'no-store', ...init }) } catch { throw new Error("Couldn't reach GitHub. Check your connection.") }
    }
    async function read() {
      const res = await call(`${url}?ref=${cfg.branch}`, { headers: headers(etag && last ? { 'If-None-Match': etag } : {}) })
      if (res.status === 304 && last) return last
      if (res.status === 404) { etag = null; return (last = { data: {}, sha: null }) }
      if (!res.ok) throw problem(res)
      etag = res.headers.get('ETag')
      const body = await res.json()
      const file = JSON.parse(atob(body.content.replace(/\s/g, '')))
      return (last = { data: await decrypt(key, file), sha: body.sha })
    }
    async function write(data, sha) {
      const sealed = { format: 'enc', version: 1, cipher: 'AES-256-GCM', ...(await encrypt(key, data)) }
      const res = await call(url, {
        method: 'PUT', headers: headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ message: 'Update', branch: cfg.branch, content: btoa(JSON.stringify(sealed)), ...(sha ? { sha } : {}) }),
      })
      etag = null
      if (res.status === 409 || res.status === 422) return false // someone else saved first: re-read and merge
      if (!res.ok) throw problem(res)
      last = { data, sha: (await res.json()).content.sha }
      return true
    }
    // Always hand out copies: the page edits what it gets, and that must never change our record of
    // what is on GitHub, or a save would compare the edit with itself and skip the upload.
    const copy = value => JSON.parse(JSON.stringify(value))
    return {
      async load() { return copy((await read()).data) },
      async save(local, merge) {
        for (let attempt = 0; attempt < 4; attempt++) {
          const current = await read()
          const merged = merge(copy(current.data), copy(local))
          if (JSON.stringify(merged) === JSON.stringify(current.data)) return copy(merged)
          if (await write(copy(merged), current.sha)) return copy(merged)
        }
        throw new Error('Not saved: others were saving at the same moment. Edit again to retry.')
      },
    }
  }

  function offlineStore(message) {
    const fail = async () => { throw new Error(message) }
    return { load: fail, save: fail }
  }

  async function open(payload, key) {
    const store = payload.notes?.token ? githubStore(payload.notes, key) : offlineStore('Saving notes is not set up yet.')
    try { store.initial = await store.load() } catch (e) { store.initial = {}; store.initialError = e.message }
    window.REPORT_DATA = payload.report
    window.REPORT_STORE = store
    const style = document.createElement('style')
    style.textContent = payload.page.css
    document.head.append(style)
    const app = $('#app')
    app.innerHTML = payload.page.body // our own markup, from the encrypted bundle
    $('#lockBtn').addEventListener('click', () => { sessionStorage.removeItem(SESSION_KEY); location.reload() })
    $('#lock').hidden = true
    app.hidden = false
    document.title = 'Report'
    const script = document.createElement('script')
    script.src = URL.createObjectURL(new Blob([payload.page.js], { type: 'text/javascript' }))
    document.body.append(script)
  }

  async function unlock(event) {
    event.preventDefault()
    const input = $('#pass')
    const button = $('#unlockBtn')
    const error = $('#lockError')
    error.textContent = ''
    if (!input.value.trim()) return (error.textContent = 'Enter the passphrase.')
    button.disabled = true
    button.textContent = 'Opening…'
    try {
      const bundle = await fetchBundle()
      const key = await deriveKey(input.value, bundle.kdf)
      let payload
      try { payload = await decrypt(key, bundle) } catch { throw new Error("That passphrase didn't work. Check it and try again.") }
      sessionStorage.setItem(SESSION_KEY, JSON.stringify({ salt: bundle.kdf.salt, key: toB64(await crypto.subtle.exportKey('raw', key)) }))
      input.value = ''
      await open(payload, key)
    } catch (e) {
      error.textContent = e.message
      button.disabled = false
      button.textContent = 'Open'
      input.select()
    }
  }

  // Stay unlocked across refreshes in this tab; closing the tab or pressing Lock forgets the key.
  async function resume() {
    const saved = JSON.parse(sessionStorage.getItem(SESSION_KEY) || 'null')
    if (!saved) return false
    try {
      const bundle = await fetchBundle()
      if (bundle.kdf.salt !== saved.salt) throw new Error('passphrase changed')
      const key = await crypto.subtle.importKey('raw', fromB64(saved.key), 'AES-GCM', true, ['encrypt', 'decrypt'])
      await open(await decrypt(key, bundle), key)
      return true
    } catch {
      sessionStorage.removeItem(SESSION_KEY)
      return false
    }
  }

  $('#lockForm').addEventListener('submit', unlock)
  resume().then(ok => { if (!ok) { $('#lock').hidden = false; $('#pass').focus() } })
})()
