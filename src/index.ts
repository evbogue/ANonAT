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
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
        <style>
          :root { --bg:#f7f7f8; --card:#fff; --border:#e3e3e6; --text:#111; --muted:#666; --accent:#111; }
          * { box-sizing: border-box; }
          body { font-family: "Inter", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 0; }
          header { display: flex; justify-content: space-between; align-items: center; padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--card); position: sticky; top: 0; }
          .brand { font-weight: 700; letter-spacing: -0.01em; }
          .auth { display: flex; align-items: center; gap: 12px; }
          .login-form { display: flex; align-items: center; gap: 8px; }
          .login-form input { padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; min-width: 200px; font-size: 1rem; }
          .btn { cursor: pointer; border: 1px solid #b7b7bb; background: linear-gradient(180deg, #2a2a2f, #111114); color: #fff; border-radius: 10px; padding: 8px 12px; font-weight: 600; box-shadow: inset 0 1px 0 rgba(255,255,255,0.18), inset 0 -2px 0 rgba(0,0,0,0.35), inset 0 10px 20px rgba(255,255,255,0.04); }
          .btn.secondary { background: linear-gradient(180deg, #ffffff, #f2f2f2); color: var(--text); box-shadow: inset 0 1px 0 rgba(255,255,255,0.7), inset 0 -1px 0 rgba(0,0,0,0.08); }
          .btn.sm { padding: 6px 10px; font-size: 1rem; }
          .user-chip { display: flex; align-items: center; gap: 10px; background: #fff; border: 1px solid var(--border); border-radius: 999px; padding: 6px 10px; }
          .avatar { width: 32px; height: 32px; border-radius: 50%; object-fit: cover; border: 1px solid var(--border); background: #ddd; }
          .avatar.interactive { cursor: pointer; box-shadow: 0 0 0 0 transparent; transition: box-shadow 120ms ease, transform 120ms ease; }
          .avatar.interactive:hover { box-shadow: 0 0 0 3px rgba(0,0,0,0.05); transform: translateY(-1px); }
          .avatar.profile { width: 72px; height: 72px; }
          main { max-width: 1100px; margin: 0 auto; padding: 24px 18px 40px; display: grid; gap: 20px; grid-template-columns: 1fr; }
          .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
          .profile-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
          .profile-meta { display: flex; flex-direction: column; gap: 8px; min-width: 240px; }
          .profile-name { font-weight: 700; font-size: 1rem; }
          .name-block { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
          .name-form { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
          .name-form input { flex: 1 1 180px; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; font-size: 1rem; }
          .pubkey-pill { background: #f0f0f2; border: 1px solid var(--border); border-radius: 10px; padding: 8px 10px; font-size: 1rem; width: fit-content; }
          .composer textarea { width: 100%; min-height: 140px; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 1rem; }
          .composer .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 10px; }
          .status { margin-top: 8px; font-size: 0.92rem; color: var(--muted); }
          .muted { color: var(--muted); }
          .feed { padding: 0; }
          .feed-list { display: flex; flex-direction: column; gap: 12px; }
          .feed-item { border: 1px solid var(--border); border-radius: 12px; padding: 12px 12px 8px; background: #fff; display: grid; grid-template-columns: 44px 1fr; gap: 12px; align-items: flex-start; }
          .feed-head { display: flex; justify-content: space-between; align-items: center; font-size: 1rem; color: var(--muted); }
          .feed-identity { display: flex; align-items: center; gap: 8px; }
          .feed-avatar .avatar { width: 40px; height: 40px; }
          .feed-main { min-width: 0; }
          .pill { background: #f0f0f2; border: 1px solid var(--border); border-radius: 999px; padding: 4px 10px; font-size: 1rem; }
          .key-hint { font-size: 0.85rem; color: var(--muted); margin-right: 8px; }
          .logout { margin-left: 8px; }
          .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
          .feed-body { margin-top: 6px; line-height: 1.5; }
          .feed-body pre { background: #f5f5f7; padding: 8px; border-radius: 8px; overflow-x: auto; }
          .feed-body blockquote { border-left: 3px solid var(--border); margin: 8px 0; padding-left: 10px; color: var(--muted); }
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
            <form id="composer-form">
              <div class="profile-row" style="margin-bottom:12px;">
                <div id="profile-avatar-wrapper">
                  <div class="avatar profile" style="background:#ddd;"></div>
                </div>
                <div class="profile-meta">
                  <div class="name-block">
                    <div id="profile-name-display" class="profile-name">Anonymous</div>
                    <div class="name-form">
                      <input id="name-input" type="text" placeholder="Name yourself" />
                      <button class="btn sm" type="button" id="name-save">Save</button>
                    </div>
                  </div>
                  <div class="pubkey-pill" id="pubkey-display">Loading key...</div>
                </div>
              </div>
              <input type="file" id="avatar-input" accept="image/*" style="display:none;" />
              <textarea id="composer-text" name="anmsg" placeholder="What are you doing in this world?"></textarea>
              <div class="actions">
                <button class="btn" type="submit">${loggedIn ? 'Sign & Publish' : 'Sign (login to publish)'}</button>
                <button class="btn secondary" type="button" id="regen-key">New keypair</button>
              </div>
              <div class="status" id="composer-status"></div>
            </form>
          </section>

          <section class="feed">
            <div id="feed-list" class="feed-list">
              <div class="muted">Loading feed...</div>
            </div>
          </section>
        </main>

        <script type="module">
          import { apds } from '/apds/apds.js'
          import { marked } from '/apds/lib/marked.esm.js'

          (async () => {
            const form = document.getElementById('composer-form')
            const statusEl = document.getElementById('composer-status')
            const textArea = document.getElementById('composer-text')
            const pubkeyEl = document.getElementById('pubkey-display')
            const regenBtn = document.getElementById('regen-key')
            const feedList = document.getElementById('feed-list')
            const profileAvatarWrapper = document.getElementById('profile-avatar-wrapper')
            const avatarInput = document.getElementById('avatar-input')
            const nameInput = document.getElementById('name-input')
            const nameSave = document.getElementById('name-save')
            const nameDisplay = document.getElementById('profile-name-display')

            const setStatus = (text, isError) => {
              if (!statusEl) return
              statusEl.textContent = text
              statusEl.style.color = isError ? 'crimson' : 'inherit'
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
              pubkeyEl.textContent = pub ? pub : 'No keypair'
            }

            await apds.start('anproto-ui')
            await ensureKeypair()
            await renderPubkey()

            const initProfile = async () => {
              try {
                const pub = await apds.pubkey()
                const avatarEl = await apds.visual(pub)
                avatarEl.classList.add('avatar', 'profile', 'interactive')
                avatarEl.alt = 'avatar'
                avatarEl.addEventListener('click', () => avatarInput?.click())

                const existingImage = await apds.get('image')
                if (existingImage) {
                  try {
                    avatarEl.src = await apds.get(existingImage)
                  } catch (err) {
                    console.warn('Could not load stored avatar', err)
                  }
                }

                if (profileAvatarWrapper) {
                  profileAvatarWrapper.innerHTML = ''
                  profileAvatarWrapper.appendChild(avatarEl)
                }

                const savedName = await apds.get('name')
                if (typeof savedName === 'string' && savedName.trim()) {
                  if (nameDisplay) nameDisplay.textContent = savedName
                  if (nameInput) nameInput.placeholder = savedName
                }
              } catch (err) {
                console.warn('Failed to init profile', err)
                setStatus('Could not load local profile', true)
              }
            }

            avatarInput?.addEventListener('change', (e) => {
              const file = e.target?.files?.[0]
              if (!file) return
              if (!file.type.startsWith('image/')) {
                setStatus('Please choose an image file', true)
                return
              }
              const maxBytes = 6 * 1024 * 1024
              if (file.size > maxBytes) {
                setStatus('Image too large (max 6MB)', true)
                return
              }

              const reader = new FileReader()
              reader.onload = (ev) => {
                const result = ev.target?.result
                if (!result) return
                const canvas = document.createElement('canvas')
                const ctx = canvas.getContext('2d')
                if (!ctx) {
                  setStatus('Canvas unsupported', true)
                  return
                }
                const img = new Image()
                img.onload = async () => {
                  try {
                    const size = 256
                    let dataUrl
                    if (img.width > size || img.height > size) {
                      const { width, height } = img
                      let cropWidth
                      let cropHeight
                      if (width > height) {
                        cropWidth = size
                        cropHeight = cropWidth * (height / width)
                      } else {
                        cropHeight = size
                        cropWidth = cropHeight * (width / height)
                      }
                      canvas.width = cropWidth
                      canvas.height = cropHeight
                      ctx.drawImage(img, 0, 0, width, height, 0, 0, cropWidth, cropHeight)
                      dataUrl = canvas.toDataURL()
                    } else {
                      canvas.width = img.width
                      canvas.height = img.height
                      ctx.drawImage(img, 0, 0)
                      dataUrl = canvas.toDataURL()
                    }
                    if (profileAvatarWrapper?.firstChild && profileAvatarWrapper.firstChild instanceof HTMLImageElement) {
                      profileAvatarWrapper.firstChild.src = dataUrl
                    }
                    const hash = await apds.make(dataUrl)
                    await apds.put('image', hash)
                    setStatus('Avatar updated', false)
                  } catch (err) {
                    console.warn('Avatar upload failed', err)
                    setStatus('Avatar upload failed', true)
                  }
                }
                img.src = result
              }
              reader.readAsDataURL(file)
            })

            nameSave?.addEventListener('click', async () => {
              const val = (nameInput?.value || '').trim()
              if (!val) {
                setStatus('Enter a name first', true)
                return
              }
              try {
                await apds.put('name', val)
                if (nameDisplay) nameDisplay.textContent = val
                if (nameInput) {
                  nameInput.value = ''
                  nameInput.placeholder = val
                }
                setStatus('Name saved', false)
              } catch (err) {
                console.warn('Name save failed', err)
                setStatus('Could not save name', true)
              }
            })

            await initProfile()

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
              } catch (err) {
                setStatus('Signing failed', true)
                return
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
                  const displayName = item.displayName || author
                  const avatarUrl = item.avatarUrl || ''
                  const time = item.time || ''
                  const bodyHtml = item.bodyHtml || ''
                  const hash = item.hash || ''
                  const keyHint = item.keyHint || ''
                  return (
                    '<div class="feed-item">' +
                    '<div class="feed-avatar">' +
                    (avatarUrl ? '<img class="avatar" src="' + avatarUrl + '" alt="avatar">' : '<div class="avatar"></div>') +
                    '</div>' +
                    '<div class="feed-main">' +
                      '<div class="feed-head">' +
                        '<div class="feed-identity">' +
                          '<div style="font-weight:600; color:#111;">' + displayName + '</div>' +
                        '</div>' +
                        '<div style="display:flex; align-items:center; gap:6px;">' +
                          (keyHint ? '<span class="key-hint">' + keyHint + '</span>' : '') +
                          (hash
                            ? '<a class="muted" href="' + hash + '" style="text-decoration:none; font-size:0.9rem;">' + time + '</a>'
                            : '<span class="muted">' + time + '</span>') +
                        '</div>' +
                      '</div>' +
                    '<div class="feed-body">' + bodyHtml + '</div>' +
                    '</div>' +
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
                  [...entries].reverse().map(async (msg) => {
                    let bodyForRender = msg.text || ''
                    let displayName = msg.author || ''
                    let avatarUrl = ''
                    try {
                      const parsed = await apds.parseYaml(msg.text || '')
                      bodyForRender = parsed?.body ?? ''
                      if (parsed?.name && typeof parsed.name === 'string') {
                        displayName = parsed.name
                      }
                      if (parsed?.image && typeof parsed.image === 'string') {
                        try {
                          const maybeDataUrl =
                            parsed.image.startsWith('data:') || parsed.image.startsWith('http')
                              ? parsed.image
                              : await apds.get(parsed.image)
                          avatarUrl = maybeDataUrl || ''
                        } catch (err) {
                          console.warn('Could not load image from yaml', err)
                        }
                      }
                    } catch (err) {
                      // fall back to raw text
                    }
                    if (!avatarUrl) {
                      try {
                        const avatarEl = await apds.visual(msg.author || '')
                        avatarUrl = avatarEl?.src || ''
                      } catch (err) {
                        // keep empty
                      }
                    }
                    return {
                      hash: msg.hash,
                      bodyHtml: marked.parse(bodyForRender),
                      author: msg.author || '',
                      displayName,
                      avatarUrl,
                      keyHint: msg.author ? msg.author.slice(0, 5) : '',
                      time: msg.ts ? await apds.human(msg.ts) : '',
                    }
                  }),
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
