import express from 'express'
import { createClient } from './client'
import { getIronSession } from 'iron-session'
import { Agent } from '@atproto/api'
import { Lexicons, LexiconDoc, ValidationError } from '@atproto/lexicon'
import path from 'path'
import fs from 'fs'
import { pathToFileURL } from 'url'

// Types for the session data stored in the browser cookie
declare module 'iron-session' {
  interface IronSessionData {
    did?: string
  }
}

const app = express()
const port = 3000
const messageLexiconPath = path.join(__dirname, '../lexicons/com.anproto.message.json')
const messageLexicon = JSON.parse(fs.readFileSync(messageLexiconPath, 'utf8')) as LexiconDoc
const lexicons = new Lexicons([messageLexicon])
const messageLexUri = 'com.anproto.message.v1'

// Session configuration (cookie settings)
const sessionConfig = {
  cookieName: 'atproto-oauth-session',
  password: 'complex_password_at_least_32_characters_long', // REPLACE THIS in production!
  cookieOptions: {
    secure: process.env.NODE_ENV === 'production',
  },
}

app.use(express.json({ limit: '10mb' }))
app.use(express.urlencoded({ extended: true, limit: '2mb' }))
app.use('/apds', express.static('apds'))

const run = async () => {
  const client = await createClient()

  app.get('/', async (req, res) => {
    const session = await getIronSession(req, res, sessionConfig)
    let profile: any = {}
    let avatarUrl = ''
    let handle = session.handle || ''

    if (session.did) {
      try {
        const oauthSession = await client.restore(session.did)
        if (!oauthSession) {
          throw new Error('Could not restore OAuth session')
        }
        const agent = new Agent(oauthSession)

        try {
          const prof = await agent.getProfile({ actor: session.did })
          profile = prof.data
          handle = profile.handle ?? ''
          avatarUrl = profile.avatar ?? ''
        } catch (e) {
          console.warn('Could not fetch profile via getProfile, falling back to record:', e)
        }

        if (!avatarUrl || !handle) {
          try {
            const { data } = await agent.com.atproto.repo.getRecord({
              repo: session.did,
              collection: 'app.bsky.actor.profile',
              rkey: 'self',
            })
            const rec = data.value
            profile = { ...rec, ...(profile || {}) }
            if (rec?.avatar && !avatarUrl) {
              const serviceUrl = new URL((agent as any).service?.toString() ?? 'https://bsky.social/')
              const cid = rec.avatar.ref?.toString() ?? ''
              if (cid) {
                avatarUrl = new URL(`xrpc/com.atproto.sync.getBlob`, serviceUrl).toString()
                avatarUrl += `?did=${encodeURIComponent(session.did!)}&cid=${encodeURIComponent(cid)}`
              }
            }
          } catch (e) {
            console.warn('Could not fetch profile record or construct avatar:', e)
          }
        }
      } catch (err) {
        console.error('Error processing session:', err)
        session.destroy()
        res.send(renderError(err))
        return
      }
    }

    res.send(
      renderHome({
        did: session.did,
        handle,
        avatarUrl,
      }),
    )
  })

  app.get('/oauth-client-metadata.json', (req, res) => {
    res.json(client.clientMetadata)
  })

app.post('/login', async (req, res) => {
  const handle = req.body.handle
  if (typeof handle !== 'string' || !handle) {
    return res.status(400).send('Handle is required')
  }

  try {
    const sess = await getIronSession(req, res, sessionConfig)
    sess.pendingHandle = handle
    await sess.save()

    const url = await client.authorize(handle, {
      // Request full atproto plus explicit write scope for com.anproto.message.v1
      scope: 'atproto repo:com.anproto.message.v1?action=create',
    })
    res.redirect(url.toString())
    } catch (err) {
      console.error(err)
      res.status(500).send('Error initiating login: ' + err)
    }
  })

  app.get('/oauth/callback', async (req, res) => {
    const params = new URLSearchParams(req.url.split('?')[1])
    try {
      const { session } = await client.callback(params)

      const reqSession = await getIronSession(req, res, sessionConfig)
      reqSession.did = session.did
      if (!reqSession.handle && reqSession.pendingHandle) {
        reqSession.handle = reqSession.pendingHandle
      }
      reqSession.pendingHandle = undefined
      await reqSession.save()

      res.redirect('/')
    } catch (err) {
      console.error(err)
      res.status(500).send('Callback failed: ' + err)
    }
  })

  app.post('/logout', async (req, res) => {
    const session = await getIronSession(req, res, sessionConfig)
    session.destroy()
    res.redirect('/')
  })

  app.post('/publish', async (req, res) => {
    const session = await getIronSession(req, res, sessionConfig)
    if (!session.did) {
      return res.status(401).json({ error: 'Not logged in' })
    }

    const { anmsg, blob, rkey, anhash: providedAnhash, blobhash: providedBlobhash } = req.body ?? {}
    if (typeof anmsg !== 'string' || !anmsg.trim()) {
      return res.status(400).json({ error: 'anmsg is required' })
    }
    const maxAnmsgLen = 20000
    if (anmsg.length > maxAnmsgLen) {
      return res.status(400).json({ error: 'anmsg too large' })
    }

    try {
      const oauthSession = await client.restore(session.did)
      if (!oauthSession) {
        session.destroy()
        return res.status(401).json({ error: 'Session expired' })
      }

      const agent = new Agent(oauthSession)
      const an = await loadAn()
      let finalBlobhash: string | undefined
      let anblob: string | undefined

      if (blob) {
        if (typeof blob !== 'string') {
          return res.status(400).json({ error: 'blob must be base64 string' })
        }
        const buf = Buffer.from(blob, 'base64')
        if (!buf.length) {
          return res.status(400).json({ error: 'blob decode failed' })
        }
        const maxBlobBytes = 6 * 1024 * 1024
        if (buf.length > maxBlobBytes) {
          return res.status(400).json({ error: 'blob too large (max 6MB)' })
        }
        anblob = blob
        finalBlobhash = await an.hash(blob)
      } else if (typeof providedBlobhash === 'string' && providedBlobhash.trim()) {
        finalBlobhash = providedBlobhash.trim()
      }

      const anhash = await an.hash(anmsg)
      if (providedAnhash && providedAnhash !== anhash) {
        return res.status(400).json({ error: 'anhash does not match anmsg hash' })
      }
      const computedRkey = toBase64Url(anhash)
      if (typeof rkey === 'string' && rkey.trim() && rkey.trim() !== computedRkey) {
        return res.status(400).json({ error: 'rkey does not match anmsg hash' })
      }

      const record = {
        $type: messageLexUri,
        anmsg,
        anhash,
        ...(anblob ? { anblob } : {}),
        ...(finalBlobhash ? { blobhash: finalBlobhash } : {}),
      }

      try {
        lexicons.assertValidRecord(messageLexUri, record)
      } catch (err) {
        const message =
          err instanceof ValidationError
            ? err.message
            : err instanceof Error
              ? err.message
              : 'Record failed lexicon validation'
        return res.status(400).json({ error: message })
      }

      await agent.com.atproto.repo.createRecord({
        repo: session.did,
        collection: messageLexUri,
        rkey: computedRkey,
        record,
      })

      res.json({ ok: true, rkey: computedRkey })
    } catch (err) {
      console.error('Publish failed:', err)
      res.status(500).json({ error: 'Publish failed', detail: String(err) })
    }
  })

  app.listen(port, () => {
    console.log(`Server running at http://localhost:${port}`)
  })
}

function renderHome({
  did,
  handle,
  avatarUrl,
}: {
  did?: string
  handle?: string
  avatarUrl?: string
}) {
  const loggedIn = Boolean(did)
  const displayHandle =
    handle ||
    (did ? `${did.slice(0, 16)}…` : '')

  return `
    <!DOCTYPE html>
    <html>
      <head>
        <title>ANProto over ATProto</title>
        <style>
          :root { --bg:#f7f7f8; --card:#fff; --border:#e3e3e6; --text:#111; --muted:#666; --accent:#111; }
          * { box-sizing: border-box; }
          body { font-family: "Inter", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 0; }
          header { display: flex; justify-content: space-between; align-items: center; padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--card); position: sticky; top: 0; }
          .brand { font-weight: 700; letter-spacing: -0.01em; }
          .auth { display: flex; align-items: center; gap: 12px; }
          .login-form { display: flex; align-items: center; gap: 8px; }
          .login-form input { padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; min-width: 200px; }
          .btn { cursor: pointer; border: 1px solid var(--border); background: var(--text); color: #fff; border-radius: 10px; padding: 8px 12px; font-weight: 600; }
          .btn.secondary { background: #fff; color: var(--text); }
          .user-chip { display: flex; align-items: center; gap: 10px; background: #fff; border: 1px solid var(--border); border-radius: 999px; padding: 6px 10px; }
          .avatar { width: 32px; height: 32px; border-radius: 50%; object-fit: cover; border: 1px solid var(--border); background: #ddd; }
          main { max-width: 960px; margin: 0 auto; padding: 24px 18px 40px; display: grid; gap: 20px; }
          .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
          .composer textarea { width: 100%; min-height: 140px; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 1rem; }
          .composer .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 10px; }
          .status { margin-top: 8px; font-size: 0.92rem; color: var(--muted); }
          .muted { color: var(--muted); }
          .feed-list { display: flex; flex-direction: column; gap: 12px; }
          .feed-item { border: 1px solid var(--border); border-radius: 12px; padding: 12px; background: #fff; }
          .feed-head { display: flex; justify-content: space-between; align-items: center; font-size: 0.9rem; color: var(--muted); }
          .pill { background: #f0f0f2; border: 1px solid var(--border); border-radius: 999px; padding: 4px 10px; font-size: 0.85rem; }
          .logout { margin-left: 8px; }
          .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
        </style>
      </head>
      <body>
        <header>
          <div class="brand">ANProto over ATProto</div>
          <div class="auth">
            ${
              loggedIn
                ? `
                <div class="user-chip">
                  ${
                    avatarUrl
                      ? `<img class="avatar" src="${avatarUrl}" alt="avatar">`
                      : `<div class="avatar"></div>`
                  }
                  <div>
                    <div style="font-weight:600">${displayHandle}</div>
                    <div style="font-size:0.85rem" class="muted">${did}</div>
                  </div>
                  <form class="logout" action="/logout" method="POST">
                    <button class="btn secondary" type="submit">Logout</button>
                  </form>
                </div>
              `
                : `
                <form class="login-form" action="/login" method="POST">
                  <input name="handle" type="text" placeholder="handle.bsky.social" required />
                  <button class="btn" type="submit">Login with Bluesky</button>
                </form>
              `
            }
          </div>
        </header>
        <main>
          <section class="card composer">
            <div class="row" style="justify-content: space-between; align-items: flex-start;">
              <div>
                <h2 style="margin:0 0 6px 0;">Compose ANProto</h2>
                <p class="muted" style="margin:0;">Sign locally with APDS, then save to your PDS.</p>
              </div>
              <div id="pubkey-display" class="muted" style="font-size:0.9rem; text-align:right;">Loading key...</div>
            </div>
            <form id="composer-form">
              <textarea id="composer-text" name="anmsg" placeholder="Write or paste your ANProto content..."></textarea>
              <div class="actions">
                <label class="muted">Attach blob (optional): <input type="file" id="composer-blob" /></label>
                <button class="btn" type="submit">${loggedIn ? 'Sign & Publish' : 'Sign (login to publish)'}</button>
                <button class="btn secondary" type="button" id="regen-key">New keypair</button>
              </div>
              <div class="status" id="composer-status"></div>
            </form>
          </section>

          <section class="card feed">
            <div class="feed-head">
              <h3 style="margin:0;">Your ANProto feed</h3>
              <span class="pill">Local APDS</span>
            </div>
            <div id="feed-list" class="feed-list">
              <div class="muted">Loading feed...</div>
            </div>
          </section>
        </main>

        <script type="module">
          import { apds } from '/apds/apds.js'

          (async () => {
            const form = document.getElementById('composer-form')
            const statusEl = document.getElementById('composer-status')
            const fileInput = document.getElementById('composer-blob')
            const textArea = document.getElementById('composer-text')
            const pubkeyEl = document.getElementById('pubkey-display')
            const regenBtn = document.getElementById('regen-key')
            const feedList = document.getElementById('feed-list')

            const setStatus = (text, isError) => {
              if (!statusEl) return
              statusEl.textContent = text
              statusEl.style.color = isError ? 'crimson' : 'inherit'
            }

            const fileToBase64 = async (file) => {
              const buf = await file.arrayBuffer()
              let binary = ''
              const bytes = new Uint8Array(buf)
              const chunk = 0x8000
              for (let i = 0; i < bytes.length; i += chunk) {
                const slice = bytes.subarray(i, i + chunk)
                binary += String.fromCharCode.apply(null, Array.from(slice))
              }
              return btoa(binary)
            }

            const ensureKeypair = async () => {
              let pub = await apds.pubkey()
              if (!pub) {
                const kp = await apds.generate()
                await apds.put('keypair', kp)
                pub = await apds.pubkey()
              }
              return pub
            }

            const renderPubkey = async () => {
              if (!pubkeyEl) return
              const pub = await apds.pubkey()
              pubkeyEl.textContent = pub ? 'ANProto pubkey: ' + pub : 'No keypair'
            }

            await apds.start('anproto-ui')
            await ensureKeypair()
            await renderPubkey()

            regenBtn?.addEventListener('click', async () => {
              const kp = await apds.generate()
              await apds.put('keypair', kp)
              await renderPubkey()
              setStatus('New keypair generated', false)
            })

            form?.addEventListener('submit', async (e) => {
              e.preventDefault()
              setStatus('Signing and publishing...', false)
              const content = (textArea?.value || '').trim()
              if (!content) {
                setStatus('Message is required', true)
                return
              }

              let payload = {}
              let derivedBlob
              let derivedBlobHash

              try {
                const protocolHash = await apds.compose(content)
                const anmsg = await apds.get(protocolHash)
                if (!anmsg) {
                  setStatus('Could not load signed message', true)
                  return
                }
                payload.anmsg = anmsg
                try {
                  const anhash = await apds.hash(anmsg)
                  payload.anhash = anhash
                } catch (err) {
                  console.warn('Could not compute anhash', err)
                }

                try {
                  const opened = await apds.open(anmsg)
                  const contentHash = opened?.substring(13)
                  if (contentHash) {
                    const body = await apds.get(contentHash)
                    if (body) {
                      derivedBlob = body
                      derivedBlobHash = contentHash
                    }
                  }
                } catch (err) {
                  console.warn('Could not derive message body from anmsg', err)
                }
              } catch (err) {
                setStatus('Signing failed', true)
                return
              }

              const file = fileInput?.files?.[0]
              if (file) {
                if (file.size > 2 * 1024 * 1024) {
                  setStatus('Blob too large (max 2MB)', true)
                  return
                }
                try {
                  const b64 = await fileToBase64(file)
                  let blobhash
                  try {
                    blobhash = await apds.hash(b64)
                  } catch (err) {
                    console.warn('Could not hash blob', err)
                  }
                  payload = { ...payload, blob: b64, ...(blobhash ? { blobhash } : {}) }
                } catch (err) {
                  setStatus('Failed to read blob', true)
                  return
                }
              } else if (derivedBlob) {
                payload = { ...payload, blob: derivedBlob, blobhash: derivedBlobHash }
              }

              try {
                const res = await fetch('/publish', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify(payload),
                })
                const data = await res.json()
                if (!res.ok) {
                  throw new Error(data?.error || 'Publish failed')
                }
                setStatus('Saved with rkey ' + data.rkey, false)
                if (textArea) textArea.value = ''
                if (fileInput) fileInput.value = ''
              } catch (err) {
                setStatus(err?.message || 'Publish failed', true)
              }
              await refreshFeed()
            })

            const renderFeedItems = (items) => {
              if (!feedList) return
              if (!items || !items.length) {
                feedList.innerHTML = '<div class="muted">No ANProto messages yet.</div>'
                return
              }
              const html = items
                .map((item) => {
                  const author = item.author || 'unknown author'
                  const time = item.time || ''
                  const text = item.text || ''
                  const hash = item.hash || ''
                  return (
                    '<div class="feed-item">' +
                    '<div class="feed-head">' +
                    '<span class="pill">' + author + '</span>' +
                    '<span class="muted">' + time + '</span>' +
                    '</div>' +
                    '<div style="margin-top:6px; white-space: pre-wrap;">' + text + '</div>' +
                    '<div class="muted" style="font-size:0.85rem; margin-top:6px;">' + hash + '</div>' +
                    '</div>'
                  )
                })
                .join('')
              feedList.innerHTML = html
            }

            async function refreshFeed() {
              if (!feedList) return
              feedList.innerHTML = '<div class="muted">Loading feed...</div>'
              try {
                const entries = (await apds.query()) || []
                if (!entries.length) {
                  renderFeedItems([])
                  return
                }
                const mapped = await Promise.all(
                  [...entries]
                    .reverse()
                    .map(async (msg) => ({
                      hash: msg.hash,
                      text: msg.text || '',
                      author: msg.author || '',
                      time: msg.ts ? await apds.human(msg.ts) : '',
                    })),
                )
                renderFeedItems(mapped)
              } catch (err) {
                console.warn('Failed to render feed', err)
                feedList.innerHTML = '<div class="muted">Could not load feed.</div>'
              }
            }

            await refreshFeed()
            setInterval(refreshFeed, 20000)
          })()
        </script>
      </body>
    </html>
  `
}

function renderError(err: any) {
  return `
    <h1>Error</h1>
    <p>Something went wrong.</p>
    <pre>${err}</pre>
    <a href="/">Go Back</a>
  `
}

run()

let anModulePromise: Promise<{ an: { hash: (d: string) => Promise<string> } }> | null = null
async function loadAn() {
  if (!anModulePromise) {
    const url = pathToFileURL(path.join(__dirname, '../apds/an.js')).href
    anModulePromise = import(url)
  }
  return (await anModulePromise).an
}

function toBase64Url(b64: string) {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
