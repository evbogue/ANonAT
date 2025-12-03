import { createHash } from 'crypto'
import express from 'express'
import { createClient } from './client'
import { getIronSession } from 'iron-session'
import { Agent } from '@atproto/api'
import { Lexicons, LexiconDoc, ValidationError } from '@atproto/lexicon'
import path from 'path'
import fs from 'fs'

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

const clearSessionCookie = (res: express.Response) => {
  // Explicitly expire the session cookie to avoid stale cross-app sessions.
  const parts = [
    `${sessionConfig.cookieName}=`,
    'Path=/',
    'Max-Age=0',
    'HttpOnly',
    'SameSite=Lax',
  ]
  if (sessionConfig.cookieOptions.secure) {
    parts.push('Secure')
  }
  res.setHeader('Set-Cookie', parts.join('; '))
}

app.use(express.json({ limit: '10mb' }))
app.use(express.urlencoded({ extended: true, limit: '2mb' }))
// Keep host consistent during the OAuth loopback flow: the OAuth libraries force
// redirect_uris to use a loopback IP (127.0.0.1), so nudge any localhost traffic
// over to that host up front to avoid mid-flow host swapping/cookie issues.
app.use((req, res, next) => {
  if (process.env.NODE_ENV !== 'production' && req.hostname === 'localhost') {
    const target = `http://127.0.0.1:${port}${req.originalUrl}`
    return res.redirect(302, target)
  }
  next()
})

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
    clearSessionCookie(res)
    res.redirect('/')
  })

  app.post('/publish', async (req, res) => {
    const session = await getIronSession(req, res, sessionConfig)
    if (!session.did) {
      return res.status(401).json({ error: 'Not logged in' })
    }

    const {
      anmsg,
      blob,
      anblob: bodyAnblob,
      rkey,
      anhash: providedAnhash,
      blobhash: providedBlobhash,
    } = req.body ?? {}
    let computedRkey: string | undefined
    if (typeof anmsg !== 'string' || !anmsg.trim()) {
      return res.status(400).json({ error: 'anmsg is required' })
    }
    if (blob && blob === anmsg) {
      return res.status(400).json({ error: 'anmsg must be the signature; blob belongs in the blob field' })
    }
    const maxAnmsgLen = 20000
    if (anmsg.length > maxAnmsgLen) {
      return res.status(400).json({ error: 'anmsg too large' })
    }

    let agent: Agent | null = null

    try {
      const oauthSession = await client.restore(session.did)
      if (!oauthSession) {
        session.destroy()
        return res.status(401).json({ error: 'Session expired' })
      }

      agent = new Agent(oauthSession)
      let finalBlobhash: string | undefined
      let anblob: string | undefined

      const incomingBlob =
        typeof bodyAnblob === 'string' && bodyAnblob.trim()
          ? bodyAnblob
          : typeof blob === 'string'
            ? blob
            : ''
      if (!incomingBlob) {
        return res.status(400).json({ error: 'anblob is required' })
      }
      if (incomingBlob) {
        const buf = Buffer.from(incomingBlob)
        if (!buf.length) {
          return res.status(400).json({ error: 'anblob decode failed' })
        }
        const maxBlobBytes = 6 * 1024 * 1024
        if (buf.length > maxBlobBytes) {
          return res.status(400).json({ error: 'anblob too large (max 6MB)' })
        }
        anblob = incomingBlob
        finalBlobhash = await hashAn(incomingBlob)
      } else if (typeof providedBlobhash === 'string' && providedBlobhash.trim()) {
        finalBlobhash = providedBlobhash.trim()
      }

      const anhash = await hashAn(anmsg)
      if (providedAnhash && providedAnhash !== anhash) {
        return res.status(400).json({ error: 'anhash does not match anmsg hash' })
      }
      computedRkey = toBase64Url(anhash)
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
      let responseData = (err as any)?.response?.data
      let responseStatus = (err as any)?.response?.status
      const responseError = typeof responseData?.error === 'string' ? responseData.error : ''
      const responseMessage =
        typeof responseData?.message === 'string'
          ? responseData.message
          : typeof (err as any)?.message === 'string'
            ? (err as any).message
            : ''
      const isDuplicate =
        (err as any)?.response?.status === 409 ||
        responseError === 'RecordAlreadyExists' ||
        responseError === 'already_exists' ||
        /already exists/i.test(responseMessage) ||
        /internal server error/i.test(responseMessage)

      if (!isDuplicate && computedRkey && session.did) {
        try {
          const ensureAgent = async () => {
            if (agent) return agent
            const oauthSession = await client.restore(session.did!)
            if (!oauthSession) return null
            return new Agent(oauthSession)
          }
          const fetchAgent = await ensureAgent()
          if (fetchAgent) {
            const existing = await fetchAgent.com.atproto.repo.getRecord({
              repo: session.did!,
              collection: messageLexUri,
              rkey: computedRkey,
            })
            if (existing?.data) {
              isDuplicate = true
              responseStatus = responseStatus || 409
              responseData = existing.data
            }
          }
        } catch {
          // ignore fallback duplicate check errors
        }
      }

      const status = isDuplicate
        ? 409
        : (err as any)?.status || (err as any)?.response?.status || 500
      const atUri =
        session.did && computedRkey ? `at://${session.did}/${messageLexUri}/${computedRkey}` : undefined
      const detail = isDuplicate
        ? {
            message: 'Message already on PDS.',
            ...(computedRkey ? { rkey: computedRkey } : {}),
            ...(atUri ? { atUri } : {}),
          }
        : responseData || responseMessage || String(err)
      console.error('Publish failed:', {
        status,
        detail,
        duplicate: isDuplicate,
        stack: (err as any)?.stack,
        responseData,
      })
      res
        .status(status)
        .json({
          code: isDuplicate ? 'already_exists' : 'publish_failed',
          error: isDuplicate ? 'Message already on PDS.' : 'Publish failed',
          ...(computedRkey ? { rkey: computedRkey } : {}),
          ...(atUri ? { atUri } : {}),
          detail,
        })
    }
  })

  app.listen(port, () => {
    console.log(`Server running at http://127.0.0.1:${port}`)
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
        <title>ANonAT</title>
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <link rel="preconnect" href="https://fonts.googleapis.com">
        <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
        <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
        <style>
          :root {
            --bg:#f7f7f8;
            --card:#fff;
            --border:#e3e3e6;
            --text:#111;
            --muted:#666;
            --accent:#111;
            --surface-soft:#f5f5f7;
            --avatar-bg:#ddd;
            --pill-bg:#f0f0f2;
            --btn-primary-bg: linear-gradient(180deg, #2a2a2f, #111114);
            --btn-primary-color:#fff;
            --btn-secondary-bg: linear-gradient(180deg, #ffffff, #f2f2f2);
            --btn-secondary-color:#111;
            --btn-border:#b7b7bb;
            --input-bg:#fff;
            --textarea-bg:#fff;
            --link:#0f66d0;
            --link-hover:#0a4fa3;
          }
          @media (prefers-color-scheme: dark) {
            :root {
              --bg:#1a1a1b;
              --card:#202023;
              --border:#353539;
              --text:#f0f0f2;
              --muted:#b1b1b7;
              --accent:#f0f0f2;
              --surface-soft:#2a2a2d;
              --input-bg:#2f2f33;
              --textarea-bg:#2f2f33;
              --avatar-bg:#3a3a3f;
              --pill-bg:#242427;
              /* Swap button treatments in dark mode */
              --btn-primary-bg: linear-gradient(180deg, #f2f2f2, #dadada);
              --btn-primary-color:#111;
              --btn-secondary-bg: linear-gradient(180deg, #1c1c1f, #0f0f12);
              --btn-secondary-color:#f5f5f5;
              --btn-border:#4c4c50;
              --link:#9ec4ff;
              --link-hover:#c8ddff;
            }
          }
          * { box-sizing: border-box; }
          body { font-family: "Inter", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 0; }
          a { color: var(--link); }
          a:hover { color: var(--link-hover); }
          header { display: flex; justify-content: space-between; align-items: center; padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--card); position: sticky; top: 0; flex-wrap: wrap; }
          .brand { font-weight: 700; letter-spacing: -0.01em; }
          .auth { display: flex; align-items: center; gap: 12px; margin-left: auto; }
          .login-form { display: flex; align-items: center; gap: 8px; }
          .login-form input { padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; min-width: 200px; font-size: 1rem; background: var(--input-bg, var(--card)); color: var(--text); }
          .btn { cursor: pointer; border: 1px solid var(--btn-border); background: var(--btn-primary-bg); color: var(--btn-primary-color); border-radius: 10px; padding: 6px 10px; font-weight: 600; font-size: 0.95rem; }
          .btn.secondary { background: var(--btn-secondary-bg); color: var(--btn-secondary-color); }
          .btn.login { background: linear-gradient(180deg, #1e9bff, #0c78d0); color: #fff; border-color: #0b6bb9; }
          .btn.danger { background: #c0392b; color: #fff; border-color: #a62c1f; }
          .user-chip { display: flex; align-items: center; gap: 10px; background: var(--card); border: 1px solid var(--border); border-radius: 999px; padding: 6px 10px; }
          .avatar { width: 32px; height: 32px; border-radius: 50%; object-fit: cover; border: 1px solid var(--border); background: var(--avatar-bg); }
          .avatar.interactive { cursor: pointer; box-shadow: 0 0 0 0 transparent; transition: box-shadow 120ms ease, transform 120ms ease; }
          .avatar.interactive:hover { box-shadow: 0 0 0 3px rgba(0,0,0,0.05); transform: translateY(-1px); }
          .avatar.profile { width: 72px; height: 72px; }
          main { max-width: 1100px; margin: 0 auto; padding: 12px 18px 32px; display: grid; gap: 16px; grid-template-columns: 1fr; }
          .card { background: var(--card); border: 1px solid var(--border); border-radius: 5px; padding: 16px; }
          .profile-row { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
          .profile-meta { display: flex; flex-direction: column; gap: 8px; min-width: 240px; }
          .profile-name { font-weight: 700; font-size: 1rem; cursor: pointer; }
          .name-block { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
          .name-form { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
          .name-form input { flex: 0 1 140px; max-width: 160px; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; font-size: 1rem; background: var(--input-bg, var(--card)); color: var(--text); }
          .pubkey-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
          .pubkey-pill { background: var(--pill-bg); border: 1px solid var(--border); border-radius: 10px; padding: 8px 10px; font-size: 0.8rem; max-width: 100%; font-family: "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace; cursor: pointer; word-break: break-all; white-space: normal; }
          .composer textarea { width: 100%; min-height: 140px; padding: 12px; border: 1px solid var(--border); border-radius: 10px; font-size: 1rem; background: var(--textarea-bg, var(--card)); color: var(--text); }
          .composer .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 10px; }
          .composer .preview-area { padding: 4px 0; min-height: 0; background: transparent; border: none; }
          .keypair-panel textarea { width: 100%; min-height: 140px; padding: 10px; border: 1px solid var(--border); border-radius: 8px; font-family: "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace; }
          .status { margin-top: 8px; font-size: 0.92rem; color: var(--muted); }
          .status-bar { margin-top: 0; font-size: 0.85rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 420px; display: flex; align-items: center; gap: 6px; font-family: "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace; background: var(--surface-soft); border: 1px solid var(--border); border-radius: 4px; padding: 4px 10px; margin-right: 8px; }
          .status-bar .prompt { color: var(--muted); }
          .status-bar input { flex: 1; border: none; background: transparent; color: inherit; font: inherit; outline: none; min-width: 0; }
          .status-mobile { display: none; }
          .muted { color: var(--muted); }
          .feed { padding: 0; }
          .feed-list { display: flex; flex-direction: column; gap: 12px; }
          .feed-item { border: 1px solid var(--border); border-radius: 5px; padding: 12px 12px 8px; background: var(--card); display: grid; grid-template-columns: 44px 1fr; gap: 12px; align-items: flex-start; }
          .feed-head { display: flex; justify-content: space-between; align-items: center; font-size: 1rem; color: var(--muted); }
          .feed-identity { display: flex; align-items: center; gap: 8px; color: var(--text); }
          .feed-avatar .avatar { width: 40px; height: 40px; }
          .feed-main { min-width: 0; }
          .pill { background: var(--pill-bg); border: 1px solid var(--border); border-radius: 999px; padding: 4px 10px; font-size: 1rem; }
          .key-hint { font-size: 0.85rem; color: var(--muted); margin-right: 8px; }
          .logout { margin-left: 8px; }
          .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
          .feed-body { margin-top: 6px; line-height: 1.5; }
          .feed-body pre { background: var(--surface-soft); padding: 8px; border-radius: 8px; overflow-x: auto; }
          .feed-body blockquote { border-left: 3px solid var(--border); margin: 8px 0; padding-left: 10px; color: var(--muted); }
          .key-hint { font-family: "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace; }
          .new-posts-btn { position: fixed; bottom: 20px; right: 20px; width: 52px; height: 52px; border-radius: 50%; border: 1px solid var(--border); background: rgba(0,0,0,0.05); color: var(--text); font-size: 1.4rem; display: flex; align-items: center; justify-content: center; box-shadow: 0 8px 20px rgba(0,0,0,0.12); cursor: pointer; transition: transform 120ms ease, box-shadow 120ms ease, background 120ms ease, color 120ms ease, border-color 120ms ease; }
          .new-posts-btn.active { background: rgba(45, 140, 240, 0.5); color: #fff; border-color: rgba(45, 140, 240, 0.5); }
          .new-posts-btn:hover { transform: translateY(-2px); box-shadow: 0 12px 24px rgba(0,0,0,0.14); }
          .hidden { display: none !important; }
          @media (max-width: 720px) {
            header { flex-direction: row; align-items: center; gap: 10px; }
            .status-desktop { display: none; }
            .status-mobile { display: flex; width: 100%; max-width: none; }
            .status-mobile.status-bar { margin: 0 0 10px 0; }
            main { padding-top: 8px; gap: 14px; }
            .composer { padding: 12px; }
            .profile-row { flex-direction: row; align-items: center; gap: 10px; flex-wrap: nowrap; }
            .profile-row #profile-avatar-wrapper { flex-shrink: 0; }
            .avatar.profile { width: 56px; height: 56px; }
            .profile-meta { flex: 1 1 auto; min-width: 0; }
            .pubkey-row { width: 100%; flex-wrap: wrap; }
            .pubkey-pill { max-width: 100%; }
            .composer textarea { min-height: 110px; padding: 10px; }
            .composer .actions { flex-direction: column; align-items: stretch; }
            .composer .actions .btn { width: 100%; text-align: center; }
          }
        </style>
      </head>
      <body>
        <header>
          <div style="display:flex; align-items:center; gap:12px; min-width:0;">
            <a class="brand" href="/#" style="color:inherit; text-decoration:none;" title="ANProto on ATProto">ANonAT</a>
            <div class="status status-bar status-desktop">
              <span class="prompt">&gt;</span>
              <input id="conn-log-input" type="text" autocomplete="off" spellcheck="false" placeholder="Ready." />
            </div>
          </div>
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
                  </div>
                  <form class="logout" action="/logout" method="POST">
                    <button class="btn secondary" type="submit">Logout</button>
                  </form>
                </div>
                  `
              : `
                <form class="login-form" action="/login" method="POST">
                  <input id="login-handle" class="hidden" name="handle" type="text" placeholder="handle.bsky.social" required />
                  <button class="btn login" id="login-btn" type="button">Login with Bluesky</button>
                </form>
              `
            }
          </div>
        </header>
        <div class="status status-bar status-mobile">
          <span class="prompt">&gt;</span>
          <input id="conn-log-input-mobile" type="text" autocomplete="off" spellcheck="false" placeholder="Ready." />
        </div>
        <main>
          <section class="card composer">
            <form id="composer-form">
              <div class="profile-row" style="margin-bottom:12px;">
                <div id="profile-avatar-wrapper">
                  <div class="avatar profile" style="background:var(--avatar-bg);"></div>
                </div>
                <div class="profile-meta">
                  <div class="name-block">
                    <div id="profile-name-display" class="profile-name">Anonymous</div>
                    <div class="name-form hidden">
                      <input id="name-input" type="text" placeholder="Name yourself" />
                      <button class="btn" type="button" id="name-save">Save</button>
                    </div>
                  </div>
                  <div class="pubkey-row">
                    <div class="pubkey-pill" id="pubkey-display">Loading key...</div>
                    <button class="btn secondary hidden" type="button" id="regen-key">New keypair</button>
                  </div>
                </div>
              </div>
              <div id="keypair-panel" class="keypair-panel hidden">
                <textarea id="keypair-textarea" placeholder="Keypair" spellcheck="false"></textarea>
                <div class="actions" id="keypair-actions" style="margin-top:8px;">
                  <button class="btn" type="button" id="keypair-save">Save</button>
                  <button class="btn secondary" type="button" id="regen-key-keypair">New keypair</button>
                  <button class="btn danger" type="button" id="delete-everything-keypair">Delete Everything</button>
                </div>
              </div>
              <input type="file" id="avatar-input" accept="image/*" style="display:none;" />
              <textarea id="composer-text" name="anmsg" placeholder="What are you doing in this world?"></textarea>
              <div id="preview-area" class="preview-area hidden"></div>
              <div class="actions" id="composer-actions">
                <button class="btn" type="button" id="preview-btn">Preview</button>
                <button class="btn hidden" type="submit" id="publish-btn">Publish</button>
                <button class="btn secondary hidden" type="button" id="cancel-preview">Cancel</button>
                <button class="btn danger hidden" type="button" id="delete-everything">Delete Everything</button>
              </div>
            </form>
          </section>

          <section class="card" id="connections-card">
            <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-bottom:8px;">
              <div class="pill">wss://pub.wiredove.net/</div>
              <div id="conn-status" class="muted" style="display:flex; align-items:center; gap:6px;">
                <span id="conn-dot" style="width:10px; height:10px; border-radius:50%; background:#c23;"></span>
              </div>
              <button class="btn secondary" type="button" id="conn-toggle">Connect</button>
            </div>
          </section>

          <section class="feed">
            <div id="feed-list" class="feed-list">
              <div class="muted">Loading feed...</div>
            </div>
          </section>

          <button id="new-posts-btn" class="new-posts-btn hidden" type="button" aria-label="New posts">↑</button>
        </main>

        <script type="module">
          import { apds } from 'https://esm.sh/gh/evbogue/apds@d9326cb/apds.js'
          import { marked } from 'https://esm.sh/gh/evbogue/apds@d9326cb/lib/marked.esm.js'

          (async () => {
            const loggedIn = ${loggedIn ? 'true' : 'false'}
            const form = document.getElementById('composer-form')
            const textArea = document.getElementById('composer-text')
            const composerActions = document.getElementById('composer-actions')
            const pubkeyEl = document.getElementById('pubkey-display')
            const regenBtn = document.getElementById('regen-key')
            const deleteAllBtn = document.getElementById('delete-everything')
            const loginForm = document.querySelector('.login-form')
            const loginBtn = document.getElementById('login-btn')
            const loginHandle = document.getElementById('login-handle')
            const connLogInputDesktop = document.getElementById('conn-log-input')
            const connLogInputMobile = document.getElementById('conn-log-input-mobile')
            const feedList = document.getElementById('feed-list')
            const loadMoreSentinel = null
            const profileAvatarWrapper = document.getElementById('profile-avatar-wrapper')
            const avatarInput = document.getElementById('avatar-input')
            const nameInput = document.getElementById('name-input')
            const nameSave = document.getElementById('name-save')
            const nameDisplay = document.getElementById('profile-name-display')
            const nameForm = document.querySelector('.name-form')
            const keypairPanel = document.getElementById('keypair-panel')
            const keypairTextarea = document.getElementById('keypair-textarea')
            const keypairSave = document.getElementById('keypair-save')
            const keypairRegen = document.getElementById('regen-key-keypair')
            const keypairDelete = document.getElementById('delete-everything-keypair')
            const keypairActions = document.getElementById('keypair-actions')
            const previewBtn = document.getElementById('preview-btn')
            const publishBtn = document.getElementById('publish-btn')
            const cancelPreviewBtn = document.getElementById('cancel-preview')
            const previewArea = document.getElementById('preview-area')
            let latestEntries = []
            const connStatus = document.getElementById('conn-status')
            const connDot = document.getElementById('conn-dot')
            const connLog = connLogInputDesktop || connLogInputMobile
            const connToggle = document.getElementById('conn-toggle')
            let ws = null
            let gossipInterval = null
            const PUB_URL = 'wss://pub.wiredove.net/'
            const outboundQueue = []
            const outboundSet = new Set()
            const pendingContent = new Set()
            let lastRenderedRoute = ''
            const gossipBackoff = new Map()
            const syncBackoff = new Map()
            let syncInFlight = false
            let sweepInFlight = false
            const abandonedGossip = new Set()
            const renderedItems = new Map()
            let dataVersion = 0
            let renderedVersion = 0
            let dataSignature = ''
            const newPostsBtn = document.getElementById('new-posts-btn')
            const showNewIndicator = () => {
              if (!newPostsBtn) return
              newPostsBtn.classList.add('active')
            }
            const hideNewIndicator = () => {
              if (!newPostsBtn) return
              newPostsBtn.classList.remove('active')
            }
            let keypairMode = false
            let previewMode = false
            const enterKeypairMode = async () => {
              if (keypairMode) return
              exitPreviewMode()
              keypairMode = true
              keypairPanel?.classList.remove('hidden')
              textArea?.classList.add('hidden')
              composerActions?.classList.add('hidden')
              pubkeyEl?.classList.add('hidden')
              try {
                const kp = await apds.keypair()
                if (keypairTextarea) keypairTextarea.value = kp || ''
              } catch (err) {
                console.warn('Could not load keypair', err)
                if (keypairTextarea) keypairTextarea.value = ''
              }
            }
            const exitKeypairMode = () => {
              keypairMode = false
              keypairPanel?.classList.add('hidden')
              textArea?.classList.remove('hidden')
              composerActions?.classList.remove('hidden')
              pubkeyEl?.classList.remove('hidden')
            }
            const enterPreviewMode = () => {
              if (previewMode) return
              previewMode = true
              if (previewArea) {
                const text = textArea?.value || ''
                previewArea.innerHTML = marked.parse(text || '')
                previewArea.classList.remove('hidden')
              }
              textArea?.classList.add('hidden')
              previewBtn?.classList.add('hidden')
              publishBtn?.classList.remove('hidden')
              cancelPreviewBtn?.classList.remove('hidden')
            }
            const exitPreviewMode = () => {
              previewMode = false
              previewArea?.classList.add('hidden')
              textArea?.classList.remove('hidden')
              publishBtn?.classList.add('hidden')
              cancelPreviewBtn?.classList.add('hidden')
              previewBtn?.classList.remove('hidden')
            }
            const setupLoginFlow = () => {
              if (!loginForm || !loginBtn || !loginHandle) return
              let primed = false
              loginBtn.addEventListener('click', () => {
                if (!primed) {
                  primed = true
                  loginHandle.classList.remove('hidden')
                  loginBtn.textContent = 'Go'
                  loginHandle.focus()
                  return
                }
                const handle = loginHandle.value.trim()
                if (!handle) {
                  loginHandle.focus()
                  return
                }
                if (typeof loginForm.requestSubmit === 'function') {
                  loginForm.requestSubmit()
                } else {
                  loginForm.submit()
                }
              })
            }
            const wipeApds = async () => {
              const confirmDelete = window.confirm('Delete all local APDS data?')
              if (!confirmDelete) return
              try {
                await apds.clear()
              } catch (err) {
                console.warn('Failed to clear apds store', err)
              }
              window.location.reload()
            }
            const markDataUpdated = () => {
              dataVersion += 1
              if (dataVersion > renderedVersion) {
                showNewIndicator()
              }
            }

            const enqueue = (val) => {
              if (!val) return false
              if (abandonedGossip.has(val)) return false
              const now = Date.now()
              const meta = gossipBackoff.get(val) || { attempts: 0, nextAt: 0 }
              if (meta.attempts >= 5) {
                abandonedGossip.add(val)
                return false
              }
              if (outboundSet.has(val)) return false
              if (now < meta.nextAt) return false
              const attempts = meta.attempts + 1
              const delayMs = Math.min(5 * 60 * 1000, 800 * Math.pow(2, attempts - 1))
              gossipBackoff.set(val, { attempts, nextAt: now + delayMs })
              outboundSet.add(val)
              outboundQueue.push(val)
              logEnqueue(val + ' (try ' + attempts + ')')
              return true
            }

            const clearBackoff = (val) => {
              gossipBackoff.delete(val)
              outboundSet.delete(val)
              pendingContent.delete(val)
              abandonedGossip.delete(val)
            }

            const hasSynced = async (hash) => {
              try {
                const marker = await apds.get('synced:' + hash)
                return Boolean(marker)
              } catch {
                return false
              }
            }

            const markSynced = async (hash) => {
              try {
                await apds.put('synced:' + hash, '1')
              } catch {
                // ignore
              }
            }

            const ensureSentinelAttached = () => {}

            const refreshEntriesFromStore = async () => {
              latestEntries = sortEntries((await apds.query()) || [])
              const sig = latestEntries.map((e) => (e.hash || '') + ':' + (e.ts || '')).join('|')
              if (sig !== dataSignature) {
                dataSignature = sig
                markDataUpdated()
              }
              return latestEntries
            }

            const collectRefs = (parsed) => {
              if (!parsed || typeof parsed !== 'object') return []
              const refs = []
              if (parsed.previous) refs.push(parsed.previous)
              if (parsed.reply) refs.push(parsed.reply)
              if (parsed.replyTo) refs.push(parsed.replyTo)
              if (parsed.image) refs.push(parsed.image)
              return refs.filter((r) => typeof r === 'string')
            }

            const requestMissingContent = async (msg) => {
              try {
                // Prefer already-opened payload
                let opened = msg.opened
                if (!opened && msg.sig) {
                  opened = await apds.open(msg.sig)
                }
                if (!opened && msg.hash) {
                  const sig = await apds.get(msg.hash)
                  if (sig) opened = await apds.open(sig)
                }
                if (!opened) return { contentHash: null, missing: false }
                const contentHash = opened.substring(13)
                const content = await apds.get(contentHash)
                if (!content) {
                  pendingContent.add(contentHash)
                  if (enqueue(contentHash)) {
                    logEvent('Requesting missing content ' + contentHash, false)
                  }
                  return { contentHash, missing: true }
                }
                clearBackoff(contentHash)
                return { contentHash, missing: false }
              } catch {
                // ignore
              }
              return { contentHash: null, missing: false }
            }

            const requestMissingForEntries = async (entries) => {
              if (!entries || !entries.length) return
              await Promise.all(entries.map(async (m) => {
                await requestMissingContent(m)
                try {
                  const parsed = await apds.parseYaml(m.text || '')
                  const refs = collectRefs(parsed)
                  for (const ref of refs) {
                    const hasRef = await apds.get(ref)
                    if (!hasRef) {
                      pendingContent.add(ref)
                      if (enqueue(ref)) {
                        logEvent('Requesting missing ref ' + ref, false)
                      }
                    } else {
                      clearBackoff(ref)
                    }
                  }
                } catch {
                  // ignore
                }
              }))
            }

            const startGossipPump = () => {
              if (gossipInterval !== null) return
              // Throttle gossip sends to avoid pegging the CPU.
              gossipInterval = window.setInterval(() => {
                if (!isWsOpen(ws)) return
                const next = outboundQueue.shift()
                if (!next) return
                outboundSet.delete(next)
                try {
                  ws.send(next)
                  logSend(next)
                  console.log('GOSSIP TX:', next)
                } catch (err) {
                  console.warn('Failed to send queued item', err)
                }
              }, 50)
            }

            const stopGossipPump = () => {
              if (gossipInterval !== null) {
                clearInterval(gossipInterval)
                gossipInterval = null
              }
              outboundQueue.length = 0
              outboundSet.clear()
            }

            const logEvent = (text, isError) => {
              if (!connLogInputDesktop && !connLogInputMobile) return
              if (connLogInputDesktop) {
                connLogInputDesktop.placeholder = text
                connLogInputDesktop.style.color = isError ? 'crimson' : 'inherit'
              }
              if (connLogInputMobile) {
                connLogInputMobile.placeholder = text
                connLogInputMobile.style.color = isError ? 'crimson' : 'inherit'
              }
              if (logEvent.clearTimer) clearTimeout(logEvent.clearTimer)
              logEvent.clearTimer = setTimeout(() => {
                if (connLogInputDesktop) {
                  connLogInputDesktop.placeholder = 'Ready.'
                  connLogInputDesktop.style.color = 'inherit'
                }
                if (connLogInputMobile) {
                  connLogInputMobile.placeholder = 'Ready.'
                  connLogInputMobile.style.color = 'inherit'
                }
              }, 15000)
            }

            const logSend = (text) => logEvent('Tx: ' + text, false)
            const logEnqueue = (text) => logEvent('Enqueued: ' + text, false)

            const setConnState = (state) => {
              if (connDot) {
                const colors = { connected: '#2d8cf0', connecting: '#f0a22d', disconnected: '#c23', error: '#c23' }
                connDot.style.background = colors[state] || '#c23'
              }
              if (connToggle) {
                const labels = { connected: 'Disconnect', connecting: 'Connecting...', disconnected: 'Connect', error: 'Connect' }
                connToggle.textContent = labels[state] || 'Connect'
              }
            }

            const isWsOpen = (sock) => sock && sock.readyState === WebSocket.OPEN

            const disconnectPub = (reason) => {
              if (ws) {
                try {
                  ws.close()
                } catch (err) {
                  // ignore
                }
              }
              ws = null
              stopGossipPump()
              setConnState('disconnected')
              if (reason) logEvent(reason, false)
            }

            const connectPub = () => {
              if (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN)) {
                logEvent('Already connecting/connected', false)
                return
              }
              try {
                ws = new WebSocket(PUB_URL)
              } catch (err) {
                logEvent('WebSocket error: ' + err, true)
                setConnState('error')
                return
              }
              setConnState('connecting')
              logEvent('Connecting to pub…', false)

              ws.addEventListener('open', async () => {
                setConnState('connected')
                startGossipPump()
                logEvent('Connected to pub', false)

                // Gossip our latest message signature so peers can pull it (isomorphic with apds server)
                try {
                  const log = await apds.query()
                  const latest = log && log.length ? log[log.length - 1] : null
                  if (latest?.sig) {
                    enqueue(latest.sig)
                    logEvent('Queued latest signature to pub', false)
                  }
                } catch (err) {
                  console.warn('Could not send latest signature', err)
                }
              })

              ws.addEventListener('message', async (ev) => {
                const payload = typeof ev.data === 'string' ? ev.data : await ev.data.text()
                logEvent('Received: ' + payload, false)
                try {
                  console.log('GOSSIP RX:', payload)
                } catch {}

                // Simple gossip handling: if it's a hash/pubkey request, respond with what we have.
                if (payload.length === 44) {
                  try {
                    // If it's a pubkey, send that author's latest signature.
                    const latest = await apds.getLatest(payload)
                    if (latest?.sig) ws.send(latest.sig)

                    // If it's a message hash we know, send the signature for it.
                    const log = await apds.query()
                    const match = log?.find((m) => m.hash === payload)
                    if (match?.sig) ws.send(match.sig)

                    // If it's a blob we have stored, send the blob itself.
                    const blob = await apds.get(payload)
                    if (blob) ws.send(blob)
                  } catch (err) {
                    console.warn('Failed to respond to hash request', err)
                  }
                  return
                }

                // Otherwise treat as a signed message/blob: store and index it locally.
                try {
                  const maybeSigHash = await apds.make(payload)
                  const opened = await apds.open(payload)
                  if (opened) {
                    // Signature path
                    await apds.add(payload)
                    await refreshEntriesFromStore()

                    // Chase dependencies: request missing content/blob and any referenced hashes.
                    const contentHash = opened.substring(13)
                    const content = await apds.get(contentHash)
                    if (!content) {
                      pendingContent.add(contentHash)
                      enqueue(contentHash)
                    } else {
                      clearBackoff(contentHash)
                      try {
                        const yaml = await apds.parseYaml(content)
                        if (yaml?.previous && !await apds.get(yaml.previous)) enqueue(yaml.previous)
                        if (yaml?.image && !await apds.get(yaml.image)) enqueue(yaml.image)
                        const refs = collectRefs(yaml)
                        for (const ref of refs) {
                          if (!await apds.get(ref)) enqueue(ref)
                          else clearBackoff(ref)
                        }
                      } catch {
                        // ignore parse errors
                      }
                    }
                    // If this message matches the current route (hash or author), re-render.
                    const currentRoute = routeFromHash()
                    const author = payload.substring(0, 44)
                    if (currentRoute.id && (currentRoute.id === maybeSigHash || currentRoute.id === author)) {
                      showNewIndicator()
                    }
                    if (pendingContent.has(maybeSigHash)) {
                      pendingContent.delete(maybeSigHash)
                      clearBackoff(maybeSigHash)
                      showNewIndicator()
                    }
                  } else {
                    // Blob path (not pubkey/hash/signature) — just store it.
                    if (pendingContent.has(maybeSigHash)) {
                      pendingContent.delete(maybeSigHash)
                      clearBackoff(maybeSigHash)
                      showNewIndicator()
                    }
                    try {
                      const parsed = await apds.parseYaml(payload)
                      const refs = collectRefs(parsed)
                      for (const ref of refs) {
                        if (!await apds.get(ref)) enqueue(ref)
                        else clearBackoff(ref)
                      }
                  } catch {
                    // ignore parse errors
                  }
                }
              } catch (err) {
                console.warn('Could not ingest message from pub', err)
              }
            })

              ws.addEventListener('close', () => {
                disconnectPub('Disconnected from pub')
              })

              ws.addEventListener('error', (err) => {
                console.warn('WS error', err)
                setConnState('error')
                stopGossipPump()
                logEvent('Connection error', true)
              })
            }

            connToggle?.addEventListener('click', () => {
              if (isWsOpen(ws) || (ws && ws.readyState === WebSocket.CONNECTING)) {
                disconnectPub('Disconnecting…')
              } else {
                connectPub()
              }
            })

            newPostsBtn?.addEventListener('click', async () => {
              hideNewIndicator()
              renderedVersion = dataVersion
              await renderRoute()
              window.scrollTo({ top: 0, behavior: 'smooth' })
            })

            connLog?.addEventListener('keydown', (e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                const val = connLog.value.trim()
                if (!val) return
                const enqueued = enqueue(val)
                if (enqueued) {
                  logEvent('Requested ' + val, false)
                } else {
                  logEvent('Skipped ' + val + ' (queued/backed off)', true)
                }
                connLog.value = ''
              }
            })

            const ensureKeypair = async () => {
              let pub = await apds.pubkey()
              if (!pub) {
                const kp = await apds.generate()
                await apds.put('keypair', kp)
                pub = await apds.pubkey()
              }
              return pub
            }

            const resolveSignatureForEntry = async (msg) => {
              if (msg?.sig) return msg.sig
              if (msg?.hash) {
                try {
                  const maybeSig = await apds.get(msg.hash)
                  if (maybeSig) {
                    const opened = await apds.open(maybeSig)
                    if (opened) return maybeSig
                  }
                } catch {
                  // ignore
                }
              }
              if (msg?.text) {
                try {
                  const opened = await apds.open(msg.text)
                  if (opened) return msg.text
                } catch {
                  // ignore
                }
              }
              return null
            }

            const buildPayloadFromSig = async (sig) => {
              if (!sig) return null
              const payload = { anmsg: sig }
              try {
                payload.anhash = await apds.hash(sig)
              } catch {
                // leave out anhash if it fails
              }
              try {
                const opened = await apds.open(sig)
                if (opened && opened.length > 13) {
                  const contentHash = opened.substring(13)
                  const maybeBlob = await apds.get(contentHash)
                  if (typeof maybeBlob === 'string' && maybeBlob.length) {
                    payload.anblob = maybeBlob
                  } else {
                    logEvent('Missing blob for ' + contentHash, true)
                    return null
                  }
                }
              } catch {
                // ignore blob failures
              }
              return payload
            }

            const publishWithRetry = async (payload, label = 'Publish') => {
              const isAlreadyExists = (res, data) => {
                const code = (data?.code || data?.error || '').toString().toLowerCase()
                const msg = (data?.message || data?.error || data?.detail?.message || '').toString().toLowerCase()
                return (
                  res?.status === 409 ||
                  code === 'already_exists' ||
                  code === 'recordalreadyexists' ||
                  msg.includes('already exists') ||
                  msg.includes('already on pds') ||
                  msg === 'message already on pds.'
                )
              }

              const send = async (body) => {
                console.log('Publish payload', label, body)
                try {
                  const res = await fetch('/publish', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body),
                  })
                  let data = {}
                  try {
                    data = await res.json()
                  } catch {
                    // ignore parse errors
                  }
                  if (!res.ok) {
                    console.warn('Publish response', label, res.status, res.statusText, data)
                  }
                  return { res, data, duplicate: isAlreadyExists(res, data) }
                } catch (err) {
                  console.error('Publish fetch failed', label, err)
                  return { res: null, data: { error: String(err) } }
                }
              }
              const first = await send(payload)
              if (first.duplicate) {
                logEvent('Message already on PDS.', false)
                return first
              }
              if (first.res?.ok) return first
              const reason = first.data?.error || first.res?.statusText || 'rejected'
              logEvent(label + ' rejected: ' + reason, true)
              let second = null
              if (payload?.anmsg) {
                const rebuilt = await buildPayloadFromSig(payload.anmsg)
                if (rebuilt) {
                  second = await send(rebuilt)
                  if (second.duplicate) {
                    logEvent('Message already on PDS.', false)
                    return second
                  }
                  if (second.res?.ok) {
                    logEvent(label + ' retry succeeded', false)
                    return second
                  }
                  const reason2 = second.data?.error || second.res?.statusText || 'retry failed'
                  logEvent(label + ' retry failed: ' + reason2, true)
                }
              }
              return first
            }

            const syncLocalToPds = async () => {
              if (!loggedIn || syncInFlight) return
              const now = Date.now()
              const marker = syncBackoff.get('sync') || { attempts: 0, nextAt: 0 }
              if (now < marker.nextAt) return
              syncInFlight = true
              try {
                const pub = await apds.pubkey()
                if (!pub) return
                const entries = sortEntries((await apds.query()) || [])
                const ours = entries.filter((e) => e.author === pub)
                for (const msg of ours) {
                  if (await hasSynced(msg.hash)) continue
                  const sig = await resolveSignatureForEntry(msg)
                  if (!sig) continue
                  const payload = await buildPayloadFromSig(sig)
                  if (!payload) continue
                  try {
                    const result = await publishWithRetry(payload, 'Sync')
                    const { res, data, duplicate } = result || {}
                    if (!res?.ok && !duplicate) {
                      // If already exists, mark synced to avoid replays.
                      if (res?.status === 409 || String(data?.error || '').toLowerCase().includes('already')) {
                        await markSynced(msg.hash)
                        continue
                      }
                      throw new Error(data?.error || 'sync failed')
                    }
                    await markSynced(msg.hash)
                  } catch (err) {
                    console.warn('Sync to PDS failed', err)
                  }
                }
                syncBackoff.set('sync', { attempts: 0, nextAt: now + 60000 })
              } finally {
                syncInFlight = false
              }
            }

            const renderPubkey = async () => {
              if (!pubkeyEl) return
              const pub = await apds.pubkey()
              pubkeyEl.textContent = pub ? pub : 'No keypair'
            }

            await apds.start('anproto-ui')
            await ensureKeypair()
            setupLoginFlow()
            await renderPubkey()
            if (loggedIn) {
              syncBackoff.set('sync', { attempts: 0, nextAt: 0 })
              syncLocalToPds()
              setInterval(syncLocalToPds, 45000)
            }
            deleteAllBtn?.addEventListener('click', wipeApds)
            keypairDelete?.addEventListener('click', wipeApds)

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
                logEvent('Could not load local profile', true)
              }
            }

            avatarInput?.addEventListener('change', (e) => {
              const file = e.target?.files?.[0]
              if (!file) return
              if (!file.type.startsWith('image/')) {
                logEvent('Please choose an image file', true)
                return
              }
              const maxBytes = 6 * 1024 * 1024
              if (file.size > maxBytes) {
                logEvent('Image too large (max 6MB)', true)
                return
              }

              const reader = new FileReader()
              reader.onload = (ev) => {
                const result = ev.target?.result
                if (!result) return
                const canvas = document.createElement('canvas')
                const ctx = canvas.getContext('2d')
                if (!ctx) {
                  logEvent('Canvas unsupported', true)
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
                    logEvent('Avatar updated', false)
                  } catch (err) {
                    console.warn('Avatar upload failed', err)
                    logEvent('Avatar upload failed', true)
                  }
                }
                img.src = result
              }
              reader.readAsDataURL(file)
            })

            nameDisplay?.addEventListener('click', () => {
              if (!nameForm || !nameInput) return
              nameForm.classList.remove('hidden')
              nameDisplay.classList.add('hidden')
              nameInput.focus()
            })

            nameSave?.addEventListener('click', async () => {
              const val = (nameInput?.value || '').trim()
              if (!val) {
                logEvent('Enter a name first', true)
                return
              }
              try {
                await apds.put('name', val)
                if (nameDisplay) {
                  nameDisplay.textContent = val
                  nameDisplay.classList.remove('hidden')
                }
                if (nameInput) {
                  nameInput.value = ''
                  nameInput.placeholder = val
                }
                if (nameForm) nameForm.classList.add('hidden')
                logEvent('Name saved', false)
              } catch (err) {
                console.warn('Name save failed', err)
                logEvent('Could not save name', true)
              }
            })

            await initProfile()
            pubkeyEl?.addEventListener('click', enterKeypairMode)
            previewBtn?.addEventListener('click', enterPreviewMode)
            cancelPreviewBtn?.addEventListener('click', () => {
              exitPreviewMode()
            })
            publishBtn?.addEventListener('click', () => enterPreviewMode())

            regenBtn?.addEventListener('click', async () => {
              const kp = await apds.generate()
              await apds.put('keypair', kp)
              await renderPubkey()
              logEvent('New keypair generated', false)
            })

            keypairRegen?.addEventListener('click', async () => {
              try {
                const kp = await apds.generate()
                await apds.put('keypair', kp)
                if (keypairTextarea) keypairTextarea.value = kp
                await renderPubkey()
                logEvent('New keypair generated', false)
              } catch (err) {
                console.warn('Keypair regen failed', err)
                logEvent('Could not regenerate keypair', true)
              }
            })

            keypairSave?.addEventListener('click', async () => {
              const val = (keypairTextarea?.value || '').trim()
              if (!val) {
                logEvent('Enter a keypair first', true)
                return
              }
              try {
                await apds.put('keypair', val)
                await renderPubkey()
                exitKeypairMode()
                logEvent('Keypair saved', false)
              } catch (err) {
                console.warn('Keypair save failed', err)
                logEvent('Could not save keypair', true)
              }
            })

            form?.addEventListener('submit', async (e) => {
              e.preventDefault()
              if (keypairMode) return
              if (!previewMode) {
                enterPreviewMode()
                return
              }
              logEvent(loggedIn ? 'Signing and publishing...' : 'Signing locally (not logged in)...', false)
              const content = (textArea?.value || '').trim()
              if (!content) {
                logEvent('Message is required', true)
                return
              }

              let payload = null
              let protocolHash = ''
              let publishOk = false

              try {
                protocolHash = await apds.compose(content)
                const sig = await apds.get(protocolHash)
                if (!sig) {
                  logEvent('Could not load signed message', true)
                  return
                }
                payload = await buildPayloadFromSig(sig)
                if (!payload) {
                  logEvent('Could not build publish payload', true)
                  return
                }
              } catch (err) {
                logEvent('Signing failed', true)
                return
              }

              try {
                if (loggedIn) {
                  const result = await publishWithRetry(payload, 'Publish')
                  const { res, data, duplicate } = result || {}
                  if (!res?.ok && !duplicate) {
                    throw new Error(data?.error || 'Publish failed')
                  }
                  publishOk = true
                  if (duplicate) {
                    logEvent('Message already on PDS.', false)
                  } else {
                    logEvent('Saved with rkey ' + data.rkey, false)
                  }
                } else {
                  logEvent('Signed locally. Login to publish to PDS.', false)
                }
              } catch (err) {
                logEvent(err?.message || 'Publish failed', true)
              }

              try {
                await refreshEntriesFromStore()
                if (textArea && (publishOk || !loggedIn)) {
                  textArea.value = ''
                }
                await renderRoute()
                renderedVersion = dataVersion
                hideNewIndicator()
                exitPreviewMode()
              } catch (err) {
                console.warn('Post render failed', err)
              }
            })

            const renderPlaceholder = (text, routeKey = '') => {
              if (!feedList) return
              feedList.innerHTML = '<div class="muted">' + text + '</div>'
              renderedItems.clear()
              lastRenderedRoute = routeKey
            }

            const renderItemHtml = (item) => {
              const author = item.author || 'unknown author'
              const displayName = item.displayName || author
              const avatarUrl = item.avatarUrl || ''
              const time = item.time || ''
              const bodyHtml = item.bodyHtml || ''
              const hashLink = item.hashLink || ''
              const keyHint = item.keyHint || ''
              const profileLink = item.author ? '#' + item.author : ''
              const missingNote = item.missingNote || ''
              return (
                '<div class="feed-item">' +
                '<div class="feed-avatar">' +
                (avatarUrl ? '<img class="avatar" src="' + avatarUrl + '" alt="avatar">' : '<div class="avatar"></div>') +
                '</div>' +
                '<div class="feed-main">' +
                  '<div class="feed-head">' +
                    '<div class="feed-identity">' +
                      (profileLink
                        ? '<a href="' + profileLink + '" style="font-weight:600; color:var(--text); text-decoration:none;">' + displayName + '</a>'
                        : '<div style="font-weight:600; color:var(--text);">' + displayName + '</div>') +
                    '</div>' +
                    '<div style="display:flex; align-items:center; gap:6px;">' +
                      (keyHint ? '<span class="key-hint">' + keyHint + '</span>' : '') +
                      (hashLink
                        ? '<a class="muted" href="' + hashLink + '" style="text-decoration:none; font-size:0.9rem;">' + time + '</a>'
                        : '<span class="muted">' + time + '</span>') +
                    '</div>' +
                  '</div>' +
                (missingNote ? '<div class="muted" style="margin-top:6px;">' + missingNote + '</div>' : '') +
                '<div class="feed-body">' + bodyHtml + '</div>' +
                '</div>' +
                '</div>'
              )
            }

            const renderList = (items, routeKey = 'feed', emptyMessage = 'No ANProto messages yet.') => {
              if (!feedList) return
              if (routeKey !== lastRenderedRoute) {
                renderedItems.clear()
                feedList.innerHTML = ''
              }

              if (!items || !items.length) {
                renderPlaceholder(emptyMessage, routeKey)
                return
              }

              const desiredKeys = new Set()
              const desiredNodes = []

              const makeSignature = (item) =>
                [
                  item.bodyHtml || '',
                  item.displayName || '',
                  item.avatarUrl || '',
                  item.keyHint || '',
                  item.time || '',
                  item.missingNote || '',
                  item.hashLink || '',
                  item.author || '',
                ].join('|')

              const createNode = (item, key) => {
                const template = document.createElement('template')
                template.innerHTML = renderItemHtml(item)
                const node = template.content.firstElementChild
                if (node) {
                  node.dataset.key = key
                }
                return node
              }

              items.forEach((item, idx) => {
                const key = item.hash || item.hashLink || (item.author ? item.author + ':' + item.time : '') || routeKey + ':' + idx
                const signature = makeSignature(item)
                desiredKeys.add(key)
                const existing = renderedItems.get(key)
                if (!existing || existing.routeKey !== routeKey) {
                  const node = createNode(item, key)
                  if (node) renderedItems.set(key, { node, signature, routeKey })
                  desiredNodes.push({ key, node })
                } else if (existing.signature !== signature) {
                  const node = createNode(item, key)
                  if (node) {
                    if (existing.node?.parentNode) {
                      existing.node.replaceWith(node)
                    }
                    renderedItems.set(key, { node, signature, routeKey })
                    desiredNodes.push({ key, node })
                  }
                } else {
                  desiredNodes.push({ key, node: existing.node })
                }
              })

              desiredNodes.forEach(({ node }, idx) => {
                if (!node) return
                const current = feedList.children[idx]
                if (current === node) return
                feedList.insertBefore(node, current || null)
              })

              while (feedList.children.length > desiredNodes.length) {
                const last = feedList.lastElementChild
                if (!last) break
                const key = last instanceof HTMLElement ? last.dataset?.key : undefined
                if (key) renderedItems.delete(key)
                last.remove()
              }

              for (const [key, record] of renderedItems.entries()) {
                if (!desiredKeys.has(key) || record.routeKey !== routeKey) {
                  record.node?.remove()
                  renderedItems.delete(key)
                }
              }
              ensureSentinelAttached()
              lastRenderedRoute = routeKey
            }

            function routeFromHash() {
              const raw = window.location.hash.replace(/^#/, '').trim()
              if (!raw) return { id: '' }
              return { id: decodeURIComponent(raw) }
            }

            const loadEntries = async () => {
              return await refreshEntriesFromStore()
            }

            const mapEntry = async (msg) => {
              let bodyForRender = msg.text || ''
              let displayName = msg.author || ''
              let avatarUrl = ''
              let missingNote = ''
              let contentHash = null
              let content = msg.text || ''

              // Derive content hash from opened/sig/hash.
              try {
                if (msg.opened) {
                  contentHash = msg.opened.substring(13)
                } else if (msg.sig) {
                  const opened = await apds.open(msg.sig)
                  if (opened) contentHash = opened.substring(13)
                } else if (msg.hash) {
                  const sig = await apds.get(msg.hash)
                  if (sig) {
                    const opened = await apds.open(sig)
                    if (opened) contentHash = opened.substring(13)
                  }
                }
              } catch {
                // ignore
              }

              // Pull content from storage if we don't have it in the message.
              if (contentHash) {
                try {
                  if (!content) content = await apds.get(contentHash) || ''
                } catch {}
                if (!content) {
                  pendingContent.add(contentHash)
                  enqueue(contentHash)
                  missingNote = 'missing blob ' + contentHash
                } else if (pendingContent.has(contentHash)) {
                  missingNote = 'missing blob ' + contentHash
                }
              }

              try {
                const parsed = await apds.parseYaml(content || msg.text || '')
                bodyForRender = parsed?.body ?? (content || msg.text || '')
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
                    if (!avatarUrl) {
                      pendingContent.add(parsed.image)
                      enqueue(parsed.image)
                    }
                  } catch (err) {
                    console.warn('Could not load image from yaml', err)
                    pendingContent.add(parsed.image)
                    enqueue(parsed.image)
                  }
                }
                // Check for previous inside the blob content.
                const refs = collectRefs(parsed)
                for (const ref of refs) {
                  if (typeof ref !== 'string') continue
                  const hasRef = await apds.get(ref)
                  if (!hasRef) {
                    pendingContent.add(ref)
                    enqueue(ref)
                    missingNote = missingNote || '⧗ Requested ref ' + ref
                  }
                }
              } catch (err) {
                // fall back to raw text
              }
              if ((!displayName || displayName === msg.author) && msg.author) {
                displayName = msg.author.slice(0, 10)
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
                hashLink: msg.hash ? '#' + msg.hash : '',
                bodyHtml: marked.parse(bodyForRender),
                author: msg.author || '',
                displayName,
                avatarUrl,
                keyHint: msg.author ? msg.author.slice(0, 5) : '',
                time: msg.ts ? await apds.human(msg.ts) : '',
                missingNote,
              }
            }

            function sortEntries(arr) {
              return [...(arr || [])].sort((a, b) => {
                const ats = Number(a?.ts || 0)
                const bts = Number(b?.ts || 0)
                return bts - ats
              })
            }

            async function renderFeedView(entriesMaybe) {
              if (!feedList) return
              try {
                const entries = sortEntries(entriesMaybe || (await loadEntries()))
                await requestMissingForEntries(entries)
                if (!entries.length) {
                  renderPlaceholder('No ANProto messages yet.', 'feed')
                  return
                }
                const mapped = await Promise.all(entries.map(mapEntry))
                renderList(mapped, 'feed', 'No ANProto messages yet.')
                renderedVersion = dataVersion
                hideNewIndicator()
              } catch (err) {
                console.warn('Failed to render feed', err)
                renderPlaceholder('Could not load feed.', 'feed')
              }
            }

            async function renderProfileView(author, entriesMaybe) {
              if (!feedList) return
              try {
                const routeKey = 'profile:' + author
                const entries = sortEntries(entriesMaybe || (latestEntries.length ? latestEntries : await loadEntries()))
                await requestMissingForEntries(entries)
                const filtered = entries.filter((e) => e.author === author)
                if (!filtered.length) {
                  renderPlaceholder('No posts for this profile.', routeKey)
                  return
                }
                const mapped = await Promise.all(filtered.map(mapEntry))
                renderList(mapped, routeKey, 'No posts for this profile.')
                renderedVersion = dataVersion
                hideNewIndicator()
              } catch (err) {
                console.warn('Failed to render profile', err)
                renderPlaceholder('Could not load profile.', 'profile:' + author)
              }
            }

            async function renderPostView(targetHash, entriesMaybe) {
              if (!feedList) return
              try {
                const entries = sortEntries(entriesMaybe || (latestEntries.length ? latestEntries : await loadEntries()))
                await requestMissingForEntries(entries)
                const found = entries.find((e) => e.hash === targetHash)
                if (!found) {
                  renderPlaceholder('Post not found.', 'post:' + targetHash)
                  return
                }
                const mapped = await mapEntry(found)
                renderList([mapped], 'post:' + targetHash, 'Post not found.')
                renderedVersion = dataVersion
                hideNewIndicator()
              } catch (err) {
                console.warn('Failed to render post', err)
                renderPlaceholder('Could not load post.', 'post:' + targetHash)
              }
            }

            async function renderRoute() {
              const route = routeFromHash()
              const entries = latestEntries.length ? latestEntries : await loadEntries()
              if (!route.id) {
                await renderFeedView(entries)
                return
              }
              const foundHash = entries.find((e) => e.hash === route.id)
              if (foundHash) {
                await renderPostView(route.id, entries)
                return
              }
              const authorMatches = entries.filter((e) => e.author === route.id)
              if (authorMatches.length) {
                await renderProfileView(route.id, entries)
                return
              }
              if (route.id.length === 44 && isWsOpen(ws)) {
                enqueue(route.id)
                logEvent('Requesting route from pub: ' + route.id, false)
              }
              renderPlaceholder('Nothing found for this route.', route.id)
            }

            window.addEventListener('hashchange', renderRoute)
            await renderRoute()
            // Periodically sweep for missing blobs/previous/replies and enqueue them.
            setInterval(async () => {
              if (sweepInFlight) return
              sweepInFlight = true
              try {
                const entries = (await apds.query()) || []
                await requestMissingForEntries(entries)
              } catch (err) {
                console.warn('Sweep missing failed', err)
              } finally {
                sweepInFlight = false
              }
            }, 5000)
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

async function hashAn(data: string) {
  return createHash('sha256').update(data, 'utf8').digest('base64')
}

function toBase64Url(b64: string) {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
