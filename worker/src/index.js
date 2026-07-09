export default {
  async fetch(request, env) {
    // 存储降级：有 R2（env.PAGES）用 R2；否则回退到 KV（env.PAGES_KV）。
    // 生产绑定 R2，行为完全不变；免费额度/无 R2 环境可只绑 PAGES_KV 跑通。
    if (!env.PAGES && env.PAGES_KV) {
      env = { ...env, PAGES: kvPagesAdapter(env.PAGES_KV) }
    }

    const url = new URL(request.url)
    const path = url.pathname
    const method = request.method

    if (path === "/api/v1/register" && method === "POST") return handleRegister(request, env)
    if (path === "/api/v1/transcript" && method === "POST") return handleTranscriptPublish(request, env)
    if (path === "/api/v1/publish" && method === "POST") {
      const auth = request.headers.get("Authorization")
      if (auth && auth.startsWith("Bearer ob_")) {
        return handlePublish(request, env)
      }
      return handleGuestPublish(request, env)
    }
    if (path === "/api/v1/documents" && method === "GET") return handleList(request, env)
    if (path === "/api/v1/documents" && method === "DELETE") return handleRemove(request, env)
    if (path === "/api/v1/upload-image" && method === "POST") return handleUploadImage(request, env)
    if (path === "/api/v1/transcript-image" && method === "POST") return handleTranscriptImage(request, env)
    if (path === "/api/v1/account" && method === "PUT") return handleUpdateAccount(request, env)
    if (path === "/api/v1/login" && method === "GET") return handleLoginPage(request, env)
    if (path === "/api/v1/login" && method === "POST") return handleLoginSubmit(request, env)

    if (path.startsWith("/images/")) return serveImage(path, env)
    if (path.startsWith("/@")) return serveNamespacedPage(path, env)
    if (path.startsWith("/") && path.length > 1) return servePage(path.slice(1), env)

    return new Response("Not Found", { status: 404 })
  }
}

// Registration is permanently disabled.
// The first admin user is created during initial deployment
// via ADMIN_EMAIL / ADMIN_PASSWORD env vars.
// This endpoint is kept to return a clear error instead of 404.
async function handleRegister(request, env) {
  return json({ error: "Registration is closed" }, 403)
}

async function verifyAuth(request, env) {
  const auth = request.headers.get("Authorization")
  if (!auth || !auth.startsWith("Bearer ob_")) return null

  const key = auth.slice(7)
  const keyHash = await sha256(key)
  const entry = await env.USERS.get("apikey:" + keyHash)
  if (!entry) return null

  const { userId } = JSON.parse(entry)
  const userData = await env.USERS.get("user:" + userId)
  if (!userData) return null

  return { userId, user: JSON.parse(userData) }
}

async function handlePublish(request, env) {
  const auth = await verifyAuth(request, env)
  if (!auth) return json({ error: "Invalid API key" }, 401)

  let body
  try {
    body = await request.json()
  } catch {
    return json({ error: "Invalid request body" }, 400)
  }

  const { markdown, title: titleParam, slug: slugParam, namespaced } = body

  if (!markdown || typeof markdown !== "string" || markdown.trim().length === 0) {
    return json({ error: "Missing markdown field" }, 400)
  }

  const markdownBytes = new TextEncoder().encode(markdown).length
  if (markdownBytes > 262144) {
    return json({ error: "Markdown too large (max 262144 bytes)" }, 413)
  }

  if (namespaced) {
    if (!slugParam) {
      return json({ error: "--namespace requires a slug" }, 400)
    }
    if (!auth.user.username) {
      return json({ error: "Username required for namespaced publishing" }, 403)
    }
    if (!/^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$/.test(slugParam)) {
      return json({ error: "Invalid slug format" }, 400)
    }

    const kvKey = `ns:${auth.user.username}/${slugParam}`
    const existing = await env.DOCS.get(kvKey)
    const isNew = !existing

    const title = titleParam || extractTitle(markdown) || "Untitled"
    const html = renderMarkdown(markdown)

    const htmlBytes = new TextEncoder().encode(html).length
    if (htmlBytes > 524288) {
      return json({ error: "Rendered HTML too large (max 524288 bytes)" }, 413)
    }

    const now = new Date().toISOString()
    const r2Key = `pages/@${auth.user.username}/${slugParam}/index.html`
    await env.PAGES.put(r2Key, html, {
      httpMetadata: { contentType: "text/html" },
      customMetadata: { userId: auth.userId, title, slug: slugParam, username: auth.user.username, createdAt: now, updatedAt: now }
    })

    const meta = { slug: slugParam, title, userId: auth.userId, username: auth.user.username, source: "api", createdAt: now, updatedAt: now }
    await env.DOCS.put(kvKey, JSON.stringify(meta))
    await env.DOCS.put(`user:${auth.userId}:docs:@${auth.user.username}/${slugParam}`, "1")

    const baseUrl = getBaseUrl(request)
    return json({
      slug: slugParam,
      username: auth.user.username,
      url: `${baseUrl}/@${auth.user.username}/${slugParam}`,
      title,
      expiresAt: null,
      ttlDays: null,
      created: isNew
    }, isNew ? 201 : 200)
  }

  let slug
  let isNew = true

  if (slugParam) {
    if (!/^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$/.test(slugParam)) {
      return json({ error: "Invalid slug format" }, 400)
    }
    const existing = await env.DOCS.get("doc:" + slugParam)
    if (existing) {
      const doc = JSON.parse(existing)
      if (doc.userId !== auth.userId) {
        return json({ error: "Document not owned by user" }, 403)
      }
      isNew = false
    }
    slug = slugParam
  } else {
    slug = await allocateSlug(env)
    if (!slug) {
      return json({ error: "Failed to allocate document slug" }, 503)
    }
  }

  const title = titleParam || extractTitle(markdown) || "Untitled"
  const html = renderMarkdown(markdown)

  const htmlBytes = new TextEncoder().encode(html).length
  if (htmlBytes > 524288) {
    return json({ error: "Rendered HTML too large (max 524288 bytes)" }, 413)
  }

  const now = new Date().toISOString()
  const expiresAt = new Date(Date.now() + 90 * 86400000).toISOString()

  const htmlKey = `pages/${slug}/index.html`
  await env.PAGES.put(htmlKey, html, {
    httpMetadata: { contentType: "text/html" },
    customMetadata: { userId: auth.userId, title, slug, createdAt: now, updatedAt: now, expiresAt }
  })

  const meta = { slug, title, userId: auth.userId, source: "api", createdAt: now, updatedAt: now, expiresAt, ttlDays: 90 }
  await env.DOCS.put("doc:" + slug, JSON.stringify(meta), { expirationTtl: 90 * 86400 })
  await env.DOCS.put("user:" + auth.userId + ":docs:" + slug, "1", { expirationTtl: 90 * 86400 })

  const baseUrl = getBaseUrl(request)

  return json({
    slug,
    username: null,
    url: `${baseUrl}/${slug}`,
    title,
    expiresAt,
    ttlDays: 90,
    created: isNew
  }, isNew ? 201 : 200)
}

async function handleGuestPublish(request, env) {
  let body
  try { body = await request.json() } catch {
    return json({ error: "Invalid request body" }, 400)
  }

  const { markdown, title: titleParam, slug: slugParam, temp } = body

  if (!temp) {
    return json({ error: "Invalid API key" }, 401)
  }

  if (!markdown || typeof markdown !== "string" || markdown.trim().length === 0) {
    return json({ error: "Missing markdown field" }, 400)
  }

  const markdownBytes = new TextEncoder().encode(markdown).length
  if (markdownBytes > 262144) {
    return json({ error: "Markdown too large (max 262144 bytes)" }, 413)
  }

  let slug
  if (slugParam) {
    if (!/^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$/.test(slugParam)) {
      return json({ error: "Invalid slug format" }, 400)
    }
    const [existingDoc, existingGuest] = await Promise.all([
      env.DOCS.get("doc:" + slugParam),
      env.DOCS.get("guest:" + slugParam)
    ])
    if (existingDoc || existingGuest) {
      return json({ error: "Slug already taken" }, 409)
    }
    slug = slugParam
  } else {
    slug = await allocateGuestSlug(env)
    if (!slug) {
      return json({ error: "Failed to allocate document slug" }, 503)
    }
  }

  const title = titleParam || extractTitle(markdown) || "Untitled"
  const html = renderMarkdown(markdown)

  const htmlBytes = new TextEncoder().encode(html).length
  if (htmlBytes > 524288) {
    return json({ error: "Rendered HTML too large (max 524288 bytes)" }, 413)
  }

  const now = new Date().toISOString()
  const expiresAt = new Date(Date.now() + 3600000).toISOString()

  const htmlKey = `pages/guest/${slug}/index.html`
  await env.PAGES.put(htmlKey, html, {
    httpMetadata: { contentType: "text/html" },
    customMetadata: { title, slug, guest: "true", createdAt: now, expiresAt }
  })

  const meta = { slug, title, guest: true, source: "guest", createdAt: now, expiresAt, ttlMinutes: 60 }
  await env.DOCS.put("guest:" + slug, JSON.stringify(meta), { expirationTtl: 3600 })

  const baseUrl = getBaseUrl(request)
  return json({
    slug, url: `${baseUrl}/${slug}`,
    title, expiresAt, ttlMinutes: 60, guest: true
  }, 201)
}

async function allocateGuestSlug(env) {
  for (let i = 0; i < 5; i++) {
    const slug = generateSlug()
    const [existingDoc, existingGuest] = await Promise.all([
      env.DOCS.get("doc:" + slug),
      env.DOCS.get("guest:" + slug)
    ])
    if (!existingDoc && !existingGuest) return slug
  }
  return null
}

// 通用 transcript 发布：只认「带角色的 markdown 消息列表」这一通用信封，
// 不认识任何 Happy 概念（工具、选项等）。Happy 把 tools/options 自行序列化进
// message.markdown 的 :::details / :::choices 通用块里。
async function handleTranscriptPublish(request, env) {
  let body
  try { body = await request.json() } catch {
    return json({ error: "Invalid request body" }, 400)
  }

  const { temp, theme, meta, messages } = body

  if (!temp) {
    return json({ error: "temp must be true for transcript share" }, 401)
  }

  if (!Array.isArray(messages) || messages.length === 0) {
    return json({ error: "Missing messages field" }, 400)
  }

  const activeTheme = theme === "chat" ? "chat" : "document"

  // 校验每条 message，并检查单条 markdown 大小上限（256KB，沿用现有约定）
  const normMessages = []
  for (const msg of messages) {
    if (!msg || typeof msg !== "object") {
      return json({ error: "Invalid message entry" }, 400)
    }
    const role = (typeof msg.role === "string" && msg.role.trim()) ? msg.role.trim() : "assistant"
    const markdown = typeof msg.markdown === "string" ? msg.markdown : ""
    const markdownBytes = new TextEncoder().encode(markdown).length
    if (markdownBytes > 262144) {
      return json({ error: "Markdown too large (max 262144 bytes)" }, 413)
    }
    const name = (typeof msg.name === "string" && msg.name.trim()) ? msg.name.trim() : null
    normMessages.push({ role, name, markdown })
  }

  const metaObj = (meta && typeof meta === "object") ? meta : {}
  const title = (typeof metaObj.title === "string" && metaObj.title.trim())
    ? metaObj.title.trim()
    : "Shared transcript"

  const slug = await allocateGuestSlug(env)
  if (!slug) {
    return json({ error: "Failed to allocate document slug" }, 503)
  }

  const html = renderTranscript({ theme: activeTheme, meta: metaObj, messages: normMessages })

  const htmlBytes = new TextEncoder().encode(html).length
  if (htmlBytes > 524288) {
    return json({ error: "Rendered HTML too large (max 524288 bytes)" }, 413)
  }

  const now = new Date().toISOString()
  const expiresAt = new Date(Date.now() + 3600000).toISOString()

  const htmlKey = `pages/guest/${slug}/index.html`
  await env.PAGES.put(htmlKey, html, {
    httpMetadata: { contentType: "text/html" },
    customMetadata: { title, slug, guest: "true", kind: "transcript", createdAt: now, expiresAt }
  })

  const metaEntry = { slug, title, guest: true, source: "transcript", kind: "transcript", createdAt: now, expiresAt, ttlMinutes: 60 }
  await env.DOCS.put("guest:" + slug, JSON.stringify(metaEntry), { expirationTtl: 3600 })

  const baseUrl = getBaseUrl(request)
  return json({
    slug, url: `${baseUrl}/${slug}`,
    title, expiresAt, ttlMinutes: 60, guest: true
  }, 201)
}

async function handleList(request, env) {
  const auth = await verifyAuth(request, env)
  if (!auth) return json({ error: "Invalid API key" }, 401)

  const prefix = "user:" + auth.userId + ":docs:"
  const result = await env.DOCS.list({ prefix })

  const docs = []
  for (const key of result.keys) {
    const suffix = key.name.slice(prefix.length)
    if (suffix.startsWith("@")) {
      const docData = await env.DOCS.get("ns:" + suffix.slice(1))
      if (!docData) continue
      const doc = JSON.parse(docData)
      const baseUrl = getBaseUrl(request)
      docs.push({
        slug: doc.slug,
        username: doc.username,
        title: doc.title,
        url: `${baseUrl}/@${doc.username}/${doc.slug}`,
        source: doc.source,
        updatedAt: doc.updatedAt,
        expiresAt: null
      })
    } else {
      const docData = await env.DOCS.get("doc:" + suffix)
      if (!docData) continue
      const doc = JSON.parse(docData)
      const baseUrl = getBaseUrl(request)
      docs.push({
        slug: doc.slug,
        username: null,
        title: doc.title,
        url: `${baseUrl}/${suffix}`,
        source: doc.source,
        updatedAt: doc.updatedAt,
        expiresAt: doc.expiresAt
      })
    }
  }

  docs.sort((a, b) => new Date(b.updatedAt) - new Date(a.updatedAt))

  return json({ documents: docs })
}

async function handleRemove(request, env) {
  const auth = await verifyAuth(request, env)
  if (!auth) return json({ error: "Invalid API key" }, 401)

  const url = new URL(request.url)
  const slug = url.searchParams.get("slug")
  const namespaced = url.searchParams.get("namespaced") === "true"

  if (!slug) {
    return json({ error: "Missing slug parameter" }, 400)
  }

  if (namespaced) {
    if (!auth.user.username) {
      return json({ error: "Username required for namespaced operations" }, 403)
    }
    const kvKey = `ns:${auth.user.username}/${slug}`
    const docData = await env.DOCS.get(kvKey)
    if (!docData) {
      return json({ error: "Document not found" }, 404)
    }
    const doc = JSON.parse(docData)
    if (doc.userId !== auth.userId) {
      return json({ error: "Document not owned by user" }, 403)
    }
    await env.PAGES.delete(`pages/@${auth.user.username}/${slug}/index.html`)
    await env.DOCS.delete(kvKey)
    await env.DOCS.delete(`user:${auth.userId}:docs:@${auth.user.username}/${slug}`)
    return json({ ok: true })
  }

  const docData = await env.DOCS.get("doc:" + slug)
  if (!docData) {
    return json({ error: "Document not found" }, 404)
  }

  const doc = JSON.parse(docData)
  if (doc.userId !== auth.userId) {
    return json({ error: "Document not owned by user" }, 403)
  }

  await env.PAGES.delete("pages/" + slug + "/index.html")
  await env.DOCS.delete("doc:" + slug)
  await env.DOCS.delete("user:" + auth.userId + ":docs:" + slug)

  return json({ ok: true })
}

async function handleLoginPage(request, env) {
  const url = new URL(request.url)
  const callback = url.searchParams.get("callback") || ""

  const html = `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Login — OpenBird</title>
<style>
body{max-width:400px;margin:4rem auto;padding:0 1.5rem;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;line-height:1.6;color:#1a1a1a}
h1{font-size:1.5rem;margin-bottom:.5rem}
p{color:#555;margin-bottom:1.5rem}
label{display:block;margin-bottom:.25rem;font-weight:600;font-size:.875rem}
input{width:100%;padding:.5rem .75rem;border:1px solid #ddd;border-radius:6px;font-size:1rem;box-sizing:border-box;margin-bottom:1rem}
input:focus{outline:none;border-color:#0366d6;box-shadow:0 0 0 3px rgba(3,102,214,.15)}
button{width:100%;padding:.6rem;background:#0366d6;color:#fff;border:none;border-radius:6px;font-size:1rem;cursor:pointer}
button:hover{background:#0256b9}
.error{color:#d73a49;font-size:.875rem;margin-top:.5rem;display:none}
.hint{font-size:.8rem;color:#888;margin-top:.75rem;text-align:center}
</style>
</head>
<body>
<h1>Login to OpenBird</h1>
<p>Enter your credentials to get an API key.</p>
<form id="loginForm">
<label for="email">Email / Username</label>
<input type="text" id="email" name="email" placeholder="admin@example.com" autocomplete="username" required>
<label for="password">Password</label>
<input type="password" id="password" name="password" placeholder="Enter your password" autocomplete="current-password" required>
<button type="submit">Get API Key</button>
<div class="error" id="error"></div>
</form>
<div class="hint">Don't have an account? Use <code>curl</code> to register first.</div>
<script>
const callback = ${JSON.stringify(callback)}
document.getElementById("loginForm").addEventListener("submit", async e => {
  e.preventDefault()
  const email = document.getElementById("email").value
  const password = document.getElementById("password").value
  const errorEl = document.getElementById("error")
  try {
    const resp = await fetch("/api/v1/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    })
    const data = await resp.json()
    if (!resp.ok) { errorEl.textContent = data.error; errorEl.style.display = "block"; return }
    if (callback) {
      window.location.href = callback + "?token=" + encodeURIComponent(data.apiKey)
    } else {
      document.body.innerHTML = "<h1>API Key</h1><p style='word-break:break-all;font-family:monospace;background:#f4f4f4;padding:1rem;border-radius:6px'>" + data.apiKey + "</p><p>Save this key and use it with <code>openbird login</code>.</p>"
    }
  } catch (e) {
    errorEl.textContent = "Network error"; errorEl.style.display = "block"
  }
})
</script>
</body>
</html>`
  return new Response(html, {
    headers: { "Content-Type": "text/html", "Cache-Control": "no-store" }
  })
}

async function handleLoginSubmit(request, env) {
  let body
  try { body = await request.json() } catch {
    return json({ error: "Invalid request body" }, 400)
  }

  const { email, password } = body
  if (!email || !password) {
    return json({ error: "Email and password are required" }, 400)
  }

  const existing = await env.USERS.get("email:" + email)
  if (!existing) {
    return json({ error: "User not found" }, 404)
  }

  const userData = await env.USERS.get("user:" + existing)
  if (!userData) {
    return json({ error: "User not found" }, 404)
  }

  const user = JSON.parse(userData)
  const passwordHash = await sha256(password)
  if (user.passwordHash !== passwordHash) {
    return json({ error: "Invalid password" }, 401)
  }

  const apiKey = "ob_" + randomHex(32)
  const keyHash = await sha256(apiKey)
  const now = new Date().toISOString()
  user.keys.push({ prefix: apiKey.slice(0, 7), hash: keyHash, createdAt: now })
  await env.USERS.put("user:" + user.id, JSON.stringify(user))
  await env.USERS.put("apikey:" + keyHash, JSON.stringify({ userId: user.id, createdAt: now }))

  return json({ userId: user.id, apiKey })
}

// KV 适配成 R2 的最小子集（get/put/delete），用于无 R2 时存取页面 HTML。
function kvPagesAdapter(kv) {
  return {
    async get(key) {
      const value = await kv.get(key)
      return value === null ? null : { body: value }
    },
    async put(key, value) {
      await kv.put(key, value)
    },
    async delete(key) {
      await kv.delete(key)
    }
  }
}

async function servePage(slug, env) {
  let obj = await env.PAGES.get("pages/" + slug + "/index.html")
  if (obj) {
    return new Response(obj.body, {
      headers: {
        "Content-Type": "text/html",
        "Cache-Control": "public, max-age=3600"
      }
    })
  }

  obj = await env.PAGES.get("pages/guest/" + slug + "/index.html")
  if (!obj) {
    return new Response("Not Found", { status: 404 })
  }

  return new Response(obj.body, {
    headers: {
      "Content-Type": "text/html",
      "Cache-Control": "public, max-age=300",
      "X-Guest-Page": "true"
    }
  })
}

async function handleUploadImage(request, env) {
  const auth = await verifyAuth(request, env)
  if (!auth) return json({ error: "Invalid API key" }, 401)

  let form, file
  try {
    form = await request.formData()
    file = form.get("file")
  } catch {
    return json({ error: "Invalid form data" }, 400)
  }

  if (!file || typeof file === "string") {
    return json({ error: "Missing file field" }, 400)
  }

  const ALLOWED_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"])
  const EXT_MAP = { "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp", "image/svg+xml": ".svg" }

  const contentType = file.type
  if (!ALLOWED_TYPES.has(contentType)) {
    return json({ error: `Unsupported image type: ${contentType}` }, 400)
  }

  const buffer = await file.arrayBuffer()
  if (buffer.byteLength > 10 * 1024 * 1024) {
    return json({ error: "Image too large (max 10 MB)" }, 413)
  }

  const ext = EXT_MAP[contentType]
  const key = `images/${auth.userId}/${randomHex(16)}${ext}`
  await env.IMAGES.put(key, buffer, { httpMetadata: { contentType } })

  const baseUrl = getBaseUrl(request)
  return json({ url: `${baseUrl}/${key}` }, 201)
}

// Guest 图片上传端点：无需登录（分享场景），供 transcript 图片同源托管用。
// 接收原始图片字节（Content-Type: application/octet-stream），mime 从 X-Image-Type 读。
// 存到 IMAGES R2；无 R2 时回退 PAGES_KV（key 前缀区分，仿 kvPagesAdapter 思路）。
async function handleTranscriptImage(request, env) {
  const ALLOWED_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml"])
  const EXT_MAP = { "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp", "image/svg+xml": ".svg" }
  const MAX_BYTES = 5 * 1024 * 1024

  let mime = (request.headers.get("X-Image-Type") || "").trim().toLowerCase()
  if (!mime) {
    const ct = (request.headers.get("Content-Type") || "").trim().toLowerCase()
    // 若客户端直接用图片 mime 作为 Content-Type，也接受
    if (ct.startsWith("image/")) mime = ct.split(";")[0].trim()
  }
  if (!ALLOWED_TYPES.has(mime)) {
    return json({ error: `Unsupported image type: ${mime || "unknown"}` }, 400)
  }

  let buffer
  try {
    buffer = await request.arrayBuffer()
  } catch {
    return json({ error: "Invalid image body" }, 400)
  }
  if (!buffer || buffer.byteLength === 0) {
    return json({ error: "Empty image body" }, 400)
  }
  if (buffer.byteLength > MAX_BYTES) {
    return json({ error: "Image too large (max 5 MB)" }, 413)
  }

  const ext = EXT_MAP[mime]
  const key = `images/guest/${randomHex(16)}${ext}`
  const store = imagesStore(env)
  await store.put(key, buffer, mime)

  const baseUrl = getBaseUrl(request)
  return json({ url: `${baseUrl}/${key}` }, 201)
}

// IMAGES 存储：有 R2（env.IMAGES）用 R2；否则回退到 KV（env.PAGES_KV），
// KV 里以 img: 前缀区分，值存 base64 + contentType（KV 只存文本）。
function imagesStore(env) {
  if (env.IMAGES) {
    return {
      async put(key, buffer, contentType) {
        await env.IMAGES.put(key, buffer, { httpMetadata: { contentType } })
      },
      async get(key) {
        const obj = await env.IMAGES.get(key)
        if (!obj) return null
        return { body: obj.body, contentType: obj.httpMetadata?.contentType || "application/octet-stream" }
      }
    }
  }
  const kv = env.PAGES_KV
  return {
    async put(key, buffer, contentType) {
      if (!kv) throw new Error("No image storage backend (IMAGES/PAGES_KV) bound")
      const b64 = bytesToBase64(new Uint8Array(buffer))
      await kv.put("img:" + key, JSON.stringify({ contentType, data: b64 }))
    },
    async get(key) {
      if (!kv) return null
      const raw = await kv.get("img:" + key)
      if (!raw) return null
      const { contentType, data } = JSON.parse(raw)
      return { body: base64ToBytes(data), contentType: contentType || "application/octet-stream" }
    }
  }
}

async function serveImage(path, env) {
  const key = path.slice(1)
  const store = imagesStore(env)
  const obj = await store.get(key)
  if (!obj) {
    return new Response("Not Found", { status: 404 })
  }

  return new Response(obj.body, {
    headers: {
      "Content-Type": obj.contentType || "application/octet-stream",
      "Cache-Control": "public, max-age=31536000, immutable"
    }
  })
}

function bytesToBase64(bytes) {
  let binary = ""
  const chunk = 0x8000
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk))
  }
  return btoa(binary)
}

function base64ToBytes(b64) {
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

async function serveNamespacedPage(path, env) {
  const match = path.match(/^\/@([^/]+)\/(.+)$/)
  if (!match) return new Response("Not Found", { status: 404 })
  const [, username, slug] = match
  const obj = await env.PAGES.get(`pages/@${username}/${slug}/index.html`)
  if (!obj) return new Response("Not Found", { status: 404 })
  return new Response(obj.body, {
    headers: { "Content-Type": "text/html", "Cache-Control": "public, max-age=3600" }
  })
}

async function handleUpdateAccount(request, env) {
  const auth = await verifyAuth(request, env)
  if (!auth) return json({ error: "Invalid API key" }, 401)

  let body
  try { body = await request.json() } catch { return json({ error: "Invalid request body" }, 400) }

  const { username } = body
  if (!username || typeof username !== "string") {
    return json({ error: "Username is required" }, 400)
  }
  if (!/^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$/.test(username)) {
    return json({ error: "Invalid username format" }, 400)
  }

  auth.user.username = username
  await env.USERS.put("user:" + auth.userId, JSON.stringify(auth.user))
  return json({ username })
}

function getBaseUrl(request) {
  const url = new URL(request.url)
  return `${url.protocol}//${url.host}`
}

function extractTitle(markdown) {
  const match = markdown.match(/^#\s+(.+)/m)
  return match ? match[1].trim() : null
}

async function allocateSlug(env) {
  for (let i = 0; i < 5; i++) {
    const slug = generateSlug()
    const existing = await env.DOCS.get("doc:" + slug)
    if (!existing) return slug
  }
  return null
}

function renderMarkdown(markdown) {
  return wrapHtml(renderMarkdownFragment(markdown))
}

function renderMarkdownFragment(markdown) {
  let result = markdown

  const codeBlocks = []
  result = result.replace(/```([\s\S]*?)```/g, (_, code) => {
    const placeholder = `%%CODEBLOCK_${codeBlocks.length}%%`
    // 剥掉 fence 的信息串（语言标识），例如 ```bash / ```json 的第一行
    // 只在存在换行时剥（真正的多行围栏），避免误伤单行 ```code``` 。
    const nl = code.indexOf('\n')
    const stripped = (nl !== -1 && /^[^\s`]*$/.test(code.slice(0, nl).trim()))
      ? code.slice(nl + 1)
      : code
    codeBlocks.push(stripped)
    return placeholder
  })

  // 通用容器块 :::xxx … ::: （在其它 markdown 处理前先提取为占位符，避免被后续正则破坏）
  // 支持 :::details 标题 / :::choices；未识别的 :::xxx 按普通文本降级。
  const containerBlocks = []
  result = result.replace(/^:::(\S+)([^\n]*)\n([\s\S]*?)^:::[ \t]*$/gm, (whole, kind, arg, inner) => {
    const rendered = renderContainerBlock(kind, arg.trim(), inner)
    if (rendered === null) return whole // 未识别：原样保留，走普通文本
    const placeholder = `%%CONTAINER_${containerBlocks.length}%%`
    containerBlocks.push(rendered)
    return placeholder
  })

  result = result.replace(/^\|(.+)\|(\r?\n\|.*\|)*/gm, (match) => {
    const lines = match.split("\n")
    const rows = lines.filter((l, i) => i !== 1 || !/^[\s\|:-]+$/.test(l))
    let html = "<table>\n"
    for (let i = 0; i < rows.length; i++) {
      const tag = i === 0 ? "th" : "td"
      const cells = rows[i].split("|").filter(c => c !== undefined).slice(1, -1)
      html += "<tr>" + cells.map(c => `<${tag}>${c.trim()}</${tag}>`).join("") + "</tr>\n"
    }
    html += "</table>"
    return html
  })

  result = result.replace(/^######\s+(.+)/gm, "<h6>$1</h6>")
  result = result.replace(/^#####\s+(.+)/gm, "<h5>$1</h5>")
  result = result.replace(/^####\s+(.+)/gm, "<h4>$1</h4>")
  result = result.replace(/^###\s+(.+)/gm, "<h3>$1</h3>")
  result = result.replace(/^##\s+(.+)/gm, "<h2>$1</h2>")
  result = result.replace(/^#\s+(.+)/gm, "<h1>$1</h1>")

  result = result.replace(/^---+\s*$/gm, "<hr>")

  result = result.replace(/^>\s+(.+)/gm, "<blockquote>$1</blockquote>")

  result = result.replace(/^(\s*)[-*]\s+(.+)/gm, (_, indent, content) => {
    return `<li>${content}</li>`
  })
  result = result.replace(/(<li>.*<\/li>\n?)+/g, "<ul>$&</ul>")

  result = result.replace(/^\d+\.\s+(.+)/gm, (_, content) => {
    return `<li>${content}</li>`
  })
  result = result.replace(/(?:^<li>.*<\/li>\n?)+/gm, (match) => {
    if (!match.includes("<ol>")) {
      return `<ol>${match}</ol>`
    }
    return match
  })

  const paragraphs = result.split(/\n\n+/)
  result = paragraphs.map(p => {
    const trimmed = p.trim()
    if (!trimmed) return ""
    if (trimmed.startsWith("<")) return trimmed
    return `<p>${trimmed}</p>`
  }).join("\n")

  result = result.replace(/%%CODEBLOCK_(\d+)%%/g, (_, idx) => {
    const code = codeBlocks[parseInt(idx)]
    return `<pre><code>${escapeHtml(code.trim())}</code></pre>`
  })

  result = result.replace(/<p>%%CONTAINER_(\d+)%%<\/p>|%%CONTAINER_(\d+)%%/g, (_, a, b) => {
    return containerBlocks[parseInt(a != null ? a : b)]
  })

  result = result.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
  result = result.replace(/\*(.+?)\*/g, "<em>$1</em>")
  result = result.replace(/`([^`]+)`/g, "<code>$1</code>")
  result = result.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, '<img src="$2" alt="$1">')
  result = result.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>')

  return result
}

// 通用容器块渲染。返回 HTML 字符串；未识别的 kind 返回 null（调用方原样降级为文本）。
function renderContainerBlock(kind, arg, inner) {
  if (kind === "details") {
    const summary = arg || "详情"
    const innerHtml = inner.trim() ? renderMarkdownFragment(inner) : ""
    return `<details class="ct-details"><summary>${escapeHtml(summary)}</summary><div class="ct-details-body">${innerHtml}</div></details>`
  }
  if (kind === "choices") {
    // 解析 - [x] / - [ ] 列表项为芯片
    const chips = []
    const lines = inner.split(/\r?\n/)
    for (const line of lines) {
      const m = line.match(/^\s*[-*]\s+\[([ xX])\]\s+(.*)$/)
      if (!m) continue
      const picked = m[1].toLowerCase() === "x"
      const label = m[2].trim()
      chips.push(`<span class="ch${picked ? " pick" : ""}">${escapeHtml(label)}</span>`)
    }
    if (!chips.length) return null
    return `<div class="ct-choices">${chips.join("")}</div>`
  }
  return null
}

// ── 会话 → 语义化 HTML ──────────────────────────────────────────
// 输出一份 DOM，靠 <body> 的 theme-document / theme-chat class 切换视觉。
function renderTranscript({ theme, meta, messages }) {
  const title = (typeof meta.title === "string" && meta.title.trim()) ? meta.title.trim() : "Shared transcript"
  const subtitle = (typeof meta.subtitle === "string" && meta.subtitle.trim()) ? meta.subtitle.trim() : null
  const source = (typeof meta.source === "string" && meta.source.trim()) ? meta.source.trim() : null
  const date = (typeof meta.date === "string" && meta.date.trim()) ? meta.date.trim() : null
  const count = Number.isFinite(meta.count) ? meta.count : messages.length

  const metaBits = []
  if (source) metaBits.push(`<span class="mi">来源 <b>${escapeHtml(source)}</b></span>`)
  if (subtitle) metaBits.push(`${metaBits.length ? '<span class="sep">/</span>' : ""}<span class="mi"><b>${escapeHtml(subtitle)}</b></span>`)
  if (date) metaBits.push(`${metaBits.length ? '<span class="sep">/</span>' : ""}<span class="mi">${escapeHtml(date)}</span>`)
  metaBits.push(`${metaBits.length ? '<span class="sep">/</span>' : ""}<span class="mi">${escapeHtml(String(count))} 条消息</span>`)

  const messagesHtml = messages.map(msg => {
    const role = msg.role
    const isUser = role === "user"
    const dataRole = isUser ? "user" : "assistant"
    const displayName = msg.name || (isUser ? "你" : (role === "assistant" ? "Claude" : role))
    const avatarText = displayName && displayName[0] ? displayName[0] : (isUser ? "你" : "C")

    const bodyHtml = msg.markdown && msg.markdown.trim()
      ? renderMarkdownFragment(msg.markdown)
      : ""

    return `<section class="turn" data-role="${escapeHtml(dataRole)}">
  <div class="turn-head">
    <span class="avatar">${escapeHtml(avatarText)}</span>
    <span class="who"><b>${escapeHtml(displayName)}</b><span class="role-label">${escapeHtml(role)}</span></span>
  </div>
  <div class="turn-body">
    <div class="markdown">${bodyHtml}</div>
  </div>
</section>`
  }).join("\n")

  const brand = source || "OpenBird"
  const header = `<header class="session-head">
  <span class="badge"><span class="pulse"></span>shared transcript</span>
  <h1 class="session-title">${escapeHtml(title)}</h1>
  <div class="session-meta">${metaBits.join("")}</div>
</header>`

  const footer = `<footer class="session-foot">
  <span>via <span class="brand">${escapeHtml(brand)}</span> → OpenBird</span>
  <span>此页 1 小时后过期</span>
</footer>`

  const toggle = `<div class="theme-toggle" role="group" aria-label="主题切换">
  <button type="button" data-theme="document">文档</button>
  <span class="tog-sep">⇄</span>
  <button type="button" data-theme="chat">聊天</button>
</div>`

  return wrapSessionHtml({ title, theme, header, toggle, turnsHtml: messagesHtml, footer })
}

function wrapSessionHtml({ title, theme, header, toggle, turnsHtml, footer }) {
  const bodyClass = theme === "chat" ? "theme-chat" : "theme-document"
  return `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)} — OpenBird</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,400;9..144,600;9..144,900&family=Newsreader:ital@0;1&family=DM+Sans:wght@400;500;600&family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<style>
${SESSION_CSS}
</style>
</head>
<body class="${bodyClass}">
<div class="wrap">
${toggle}
${header}
<main class="turns">
${turnsHtml}
</main>
${footer}
</div>
<script>
(function(){
  var body=document.body;
  var KEY="openbird-session-theme";
  try{var saved=localStorage.getItem(KEY);if(saved==="chat"||saved==="document"){body.className=saved==="chat"?"theme-chat":"theme-document"}}catch(e){}
  function sync(){var chat=body.classList.contains("theme-chat");document.querySelectorAll(".theme-toggle button").forEach(function(b){b.classList.toggle("active",b.dataset.theme===(chat?"chat":"document"))})}
  document.querySelectorAll(".theme-toggle button").forEach(function(b){b.addEventListener("click",function(){var t=b.dataset.theme;body.className=t==="chat"?"theme-chat":"theme-document";try{localStorage.setItem(KEY,t)}catch(e){}sync()})});
  sync();
})();
</script>
</body>
</html>`
}

function wrapHtml(content, title) {
  const t = title || "Untitled"
  return `<!DOCTYPE html>
<html lang="zh">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(t)} — OpenBird</title>
<style>
body{max-width:768px;margin:0 auto;padding:2rem 1.5rem;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;line-height:1.6;color:#1a1a1a}
h1,h2{border-bottom:1px solid #eee;padding-bottom:.3em}
code{background:#f4f4f4;padding:.2em .4em;border-radius:3px;font-size:.9em}
pre{background:#f4f4f4;padding:1em;border-radius:6px;overflow-x:auto}
pre code{background:none;padding:0}
blockquote{border-left:4px solid #ddd;margin:1em 0;padding:.5em 1em;color:#555}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #ddd;padding:.5em .75em}
th{background:#f8f8f8}
img{max-width:100%;height:auto}
a{color:#0366d6}
</style>
</head>
<body>
<article>${content}</article>
</body>
</html>`
}

function escapeHtml(str) {
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;")
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  })
}

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str))
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("")
}

function randomHex(bytes) {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)))
    .map(b => b.toString(16).padStart(2, "0")).join("")
}

const ADJECTIVES = ["bright","calm","swift","red","blue","green","warm","cool","dark","light","sharp","soft","wild","bold","quick","slow","deep","high","low","wide","thin","long","short","clear","pure","dry","wet","raw","rare","kind","wise","fair","fine","rich","new","late","free","full","safe","sure","true","real","open","flat","pale","vast","keen","neat","warm","glad"]
const NOUNS = ["meadow","river","ocean","forest","mountain","valley","field","garden","lake","creek","hill","cliff","canyon","desert","island","shore","beach","cloud","storm","wind","rain","snow","frost","flame","stone","rock","pearl","coral","cedar","maple","pine","oak","wolf","fox","hawk","crane","swan","dove","fish","bear","deer","owl","moth","rose","lily","vine","fern","moss","leaf","seed"]

function generateSlug() {
  const pick = arr => arr[Math.floor(Math.random() * arr.length)]
  let adj1 = pick(ADJECTIVES), adj2 = pick(ADJECTIVES)
  while (adj2 === adj1) adj2 = pick(ADJECTIVES)
  return `${adj1}-${adj2}-${pick(NOUNS)}`
}

// 两套主题共享同一份语义 DOM，靠 body.theme-document / body.theme-chat 切换
const SESSION_CSS = `
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;-webkit-font-smoothing:antialiased}
.wrap{margin:0 auto;position:relative}
.turn-body>.markdown>*:first-child{margin-top:0}
.markdown img{max-width:100%;height:auto}
.ct-details>summary::-webkit-details-marker{display:none}
.ct-details>summary{list-style:none}

/* ── 主题切换钮（两套主题共用骨架，各自覆写配色）── */
.theme-toggle{position:fixed;top:16px;right:16px;z-index:50;display:inline-flex;align-items:center;
  gap:6px;padding:5px;border-radius:999px;backdrop-filter:blur(8px);font-size:13px}
.theme-toggle button{border:0;background:transparent;cursor:pointer;padding:5px 12px;border-radius:999px;
  font:inherit;font-size:13px;line-height:1;transition:all .18s}
.theme-toggle .tog-sep{opacity:.5;font-size:12px}

/* ══════════════ 文档风（浅色编辑排版，对齐 v1）══════════════ */
body.theme-document{
  --paper:#fbfaf7;--ink:#1c1a17;--muted:#8a847b;--faint:#c9c4ba;--rule:#e9e5dd;
  --accent:#b0451f;--card:#ffffff;--code-bg:#f6f3ee;
  background:var(--paper);color:var(--ink);
  font-family:"DM Sans",sans-serif;line-height:1.72;font-size:17px;
}
body.theme-document .wrap{max-width:720px;padding:72px 24px 120px}
body.theme-document .theme-toggle{background:rgba(255,255,255,.82);border:1px solid var(--rule);
  box-shadow:0 6px 20px -12px rgba(0,0,0,.3)}
body.theme-document .theme-toggle button{color:var(--muted)}
body.theme-document .theme-toggle button.active{background:var(--accent);color:#fff}
/* header */
body.theme-document .session-head{margin-bottom:56px}
body.theme-document .badge{display:inline-flex;align-items:center;gap:8px;font-size:12px;
  letter-spacing:.14em;text-transform:uppercase;color:var(--accent);font-weight:600;margin-bottom:20px}
body.theme-document .badge .pulse{width:6px;height:6px;border-radius:50%;background:var(--accent)}
body.theme-document .session-title{font-family:"Fraunces",serif;font-weight:900;
  font-size:clamp(34px,6vw,52px);line-height:1.04;letter-spacing:-.01em;margin:0 0 22px}
body.theme-document .session-meta{display:flex;flex-wrap:wrap;gap:6px 14px;color:var(--muted);
  font-size:14px;padding-bottom:26px;border-bottom:1px solid var(--rule)}
body.theme-document .session-meta b{color:var(--ink);font-weight:500}
body.theme-document .session-meta .sep{color:var(--faint)}
/* turns */
body.theme-document .turn{margin:0 0 10px}
body.theme-document .turn-head{display:flex;align-items:center;gap:10px;margin:38px 0 14px}
body.theme-document .avatar{width:26px;height:26px;border-radius:7px;display:grid;place-items:center;
  font-family:"Fraunces",serif;font-weight:600;font-size:14px;color:#fff}
body.theme-document .turn[data-role="user"] .avatar{background:#3a3632}
body.theme-document .turn[data-role="assistant"] .avatar{background:var(--accent)}
body.theme-document .who{font-weight:600;font-size:14px;display:flex;align-items:baseline;gap:8px}
body.theme-document .who .role-label{color:var(--muted);font-size:13px;font-weight:400}
body.theme-document .who .role-label::before{content:"· "}
/* user turn = 引用式排版 */
body.theme-document .turn[data-role="user"] .markdown{font-family:"Newsreader",serif;font-size:20px;
  line-height:1.55;color:#38332e;padding-left:36px;border-left:2px solid var(--rule)}
body.theme-document .turn[data-role="user"] .markdown p{margin:0}
body.theme-document .markdown p{margin:0 0 18px}
body.theme-document .markdown h1,body.theme-document .markdown h2,body.theme-document .markdown h3,
body.theme-document .markdown h4{font-family:"Fraunces",serif;font-weight:600;margin:34px 0 12px}
body.theme-document .markdown h1{font-size:28px}
body.theme-document .markdown h2{font-size:24px}
body.theme-document .markdown h3{font-size:22px}
body.theme-document .markdown ul,body.theme-document .markdown ol{margin:0 0 20px;padding-left:0;list-style:none}
body.theme-document .markdown li{position:relative;padding-left:26px;margin:0 0 10px}
body.theme-document .markdown li::before{content:"";position:absolute;left:4px;top:12px;width:7px;height:7px;
  border-radius:2px;background:var(--accent);transform:rotate(45deg)}
body.theme-document .markdown strong{font-weight:600}
body.theme-document .markdown code{font-family:"JetBrains Mono",monospace;font-size:.85em;
  background:var(--code-bg);padding:.15em .4em;border-radius:4px;
  word-break:break-word;overflow-wrap:break-word}
body.theme-document .markdown pre{background:#20201d;color:#e8e4da;border-radius:12px;padding:18px 20px;
  overflow-x:auto;max-width:100%;font-family:"JetBrains Mono",monospace;font-size:13.5px;line-height:1.7;
  margin:0 0 22px;box-shadow:0 12px 30px -18px rgba(0,0,0,.5);
  -webkit-overflow-scrolling:touch;tab-size:2;-moz-tab-size:2}
body.theme-document .markdown pre code{display:block;background:none;padding:0;color:inherit;
  font-size:inherit;white-space:pre;word-break:normal;overflow-wrap:normal;border:0}
body.theme-document .markdown blockquote{background:var(--card);border:1px solid var(--rule);
  border-left:3px solid var(--accent);border-radius:10px;padding:14px 18px;margin:0 0 22px;color:#4a453e}
body.theme-document .markdown img{border-radius:14px;display:block;margin:0 0 8px;
  box-shadow:0 20px 50px -24px rgba(0,0,0,.35)}
body.theme-document .markdown table{border-collapse:collapse;width:100%;margin:0 0 20px;font-size:15px}
body.theme-document .markdown th,body.theme-document .markdown td{border:1px solid var(--rule);padding:.5em .75em}
body.theme-document .markdown th{background:var(--code-bg)}
body.theme-document .markdown a{color:var(--accent)}
body.theme-document .markdown hr{border:0;height:1px;background:var(--rule);margin:32px 0}
/* :::details 折叠块（浅色：低调折叠条）*/
body.theme-document .ct-details{margin:0 0 22px;border:1px solid var(--rule);border-radius:9px;
  background:var(--card);overflow:hidden}
body.theme-document .ct-details>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px;
  font-size:14px;font-weight:500;color:#443f39;padding:11px 15px}
body.theme-document .ct-details>summary::-webkit-details-marker{display:none}
body.theme-document .ct-details>summary::before{content:"▸";color:var(--accent);font-size:12px;transition:transform .18s}
body.theme-document .ct-details[open]>summary::before{transform:rotate(90deg)}
body.theme-document .ct-details[open]>summary{border-bottom:1px solid var(--rule)}
body.theme-document .ct-details-body{padding:14px 16px}
body.theme-document .ct-details-body>*:first-child{margin-top:0}
body.theme-document .ct-details-body>*:last-child{margin-bottom:0}
/* :::choices 芯片（浅色：胶囊芯片）*/
body.theme-document .ct-choices{display:flex;flex-wrap:wrap;gap:8px;margin:2px 0 22px}
body.theme-document .ct-choices .ch{font-size:14px;padding:8px 15px;border:1px solid var(--rule);border-radius:999px;
  background:var(--card);color:#443f39}
body.theme-document .ct-choices .ch.pick{border-color:var(--accent);color:var(--accent);background:#faf1ec;font-weight:500}
body.theme-document .ct-choices .ch.pick::before{content:"✓ ";font-weight:600}
/* footer */
body.theme-document .session-foot{margin-top:64px;padding-top:24px;border-top:1px solid var(--rule);
  display:flex;justify-content:space-between;align-items:center;color:var(--faint);font-size:13px}
body.theme-document .session-foot .brand{font-family:"Fraunces",serif;font-weight:600;color:var(--muted)}

/* ══════════════ 聊天风（深色 Terminal Noir，对齐 v2）══════════════ */
body.theme-chat{
  --bg:#0a0a0b;--panel:#131316;--line:rgba(255,255,255,.07);--text:#e7e7ea;--muted:#7c7c88;
  --faint:#4a4a55;--green:#00ff88;--green-dim:rgba(0,255,136,.12);--amber:#ffb800;--blue:#00d4ff;
  background:var(--bg);color:var(--text);font-family:"Space Grotesk",sans-serif;
  font-size:15.5px;line-height:1.6;
  background-image:radial-gradient(circle at 50% -10%,rgba(0,255,136,.05),transparent 55%),
    linear-gradient(rgba(255,255,255,.015) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.015) 1px,transparent 1px);
  background-size:auto,32px 32px,32px 32px;background-attachment:fixed;
}
body.theme-chat .wrap{max-width:760px;padding:44px 20px 100px}
body.theme-chat .theme-toggle{background:rgba(19,19,22,.8);border:1px solid var(--line);
  font-family:"JetBrains Mono",monospace}
body.theme-chat .theme-toggle button{color:var(--muted)}
body.theme-chat .theme-toggle button.active{background:var(--green-dim);color:var(--green);
  box-shadow:0 0 14px -6px var(--green)}
/* header */
body.theme-chat .session-head{border:1px solid var(--line);border-radius:16px;
  background:linear-gradient(180deg,var(--panel),#0e0e10);padding:26px 26px 22px;margin-bottom:36px;
  position:relative;overflow:hidden}
body.theme-chat .session-head::before{content:"";position:absolute;inset:0;background:
  repeating-linear-gradient(0deg,transparent,transparent 3px,rgba(255,255,255,.012) 3px,rgba(255,255,255,.012) 4px);
  pointer-events:none}
body.theme-chat .badge{display:inline-flex;align-items:center;gap:7px;font-family:"JetBrains Mono",monospace;
  font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--green);padding:4px 10px;
  border:1px solid var(--green-dim);border-radius:6px;background:var(--green-dim);margin-bottom:16px;position:relative}
body.theme-chat .badge .pulse{width:6px;height:6px;border-radius:50%;background:var(--green);box-shadow:0 0 8px var(--green)}
body.theme-chat .session-title{font-size:clamp(24px,4.5vw,34px);font-weight:700;letter-spacing:-.02em;
  margin:0 0 14px;line-height:1.12;position:relative}
body.theme-chat .session-meta{display:flex;flex-wrap:wrap;gap:6px 14px;font-family:"JetBrains Mono",monospace;
  font-size:12px;color:var(--muted);position:relative}
body.theme-chat .session-meta b{color:var(--text);font-weight:500}
body.theme-chat .session-meta .sep{color:var(--faint)}
/* message rows */
body.theme-chat .turn{display:grid;grid-template-columns:34px minmax(0,1fr);gap:14px;margin:0 0 26px}
body.theme-chat .turn-head{display:contents}
body.theme-chat .avatar{width:34px;height:34px;border-radius:9px;display:grid;place-items:center;
  font-weight:700;font-family:"JetBrains Mono",monospace;font-size:13px;grid-row:1;grid-column:1}
body.theme-chat .turn[data-role="user"] .avatar{background:#26262c;color:#c9c9d2;border:1px solid var(--line)}
body.theme-chat .turn[data-role="assistant"] .avatar{background:var(--green-dim);color:var(--green);
  border:1px solid rgba(0,255,136,.25);box-shadow:0 0 16px -4px rgba(0,255,136,.4)}
body.theme-chat .who{font-family:"JetBrains Mono",monospace;font-size:12px;color:var(--muted);
  margin-bottom:8px;display:flex;align-items:center;gap:8px;grid-row:1;grid-column:2}
body.theme-chat .who b{color:var(--text);font-weight:500}
body.theme-chat .who .role-label::before{content:"· "}
body.theme-chat .turn-body{grid-row:2;grid-column:2;min-width:0}
/* bubble：正文 markdown 作为气泡 */
body.theme-chat .turn-body .markdown{background:var(--panel);border:1px solid var(--line);
  border-radius:4px 14px 14px 14px;padding:14px 18px;min-width:0;overflow:hidden}
body.theme-chat .turn[data-role="user"] .turn-body .markdown{background:#17171b;border-color:rgba(255,255,255,.05)}
body.theme-chat .markdown p{margin:0 0 12px}
body.theme-chat .markdown p:last-child{margin-bottom:0}
body.theme-chat .markdown h1,body.theme-chat .markdown h2,body.theme-chat .markdown h3,
body.theme-chat .markdown h4{font-size:15px;color:var(--green);margin:18px 0 10px;font-weight:600;
  font-family:"JetBrains Mono",monospace;letter-spacing:.01em}
body.theme-chat .markdown h1::before,body.theme-chat .markdown h2::before,
body.theme-chat .markdown h3::before,body.theme-chat .markdown h4::before{content:"# ";color:var(--faint)}
body.theme-chat .markdown ul,body.theme-chat .markdown ol{margin:0 0 14px;padding-left:0;list-style:none}
body.theme-chat .markdown li{position:relative;padding-left:22px;margin:0 0 8px}
body.theme-chat .markdown li::before{content:"▸";position:absolute;left:2px;color:var(--green);font-size:12px;top:2px}
body.theme-chat .markdown strong{color:#fff;font-weight:600}
body.theme-chat .markdown code{font-family:"JetBrains Mono",monospace;font-size:.86em;background:#000;
  color:var(--amber);padding:.12em .4em;border-radius:4px;border:1px solid var(--line);
  word-break:break-word;overflow-wrap:break-word}
body.theme-chat .markdown pre{background:#050506;border:1px solid var(--line);border-radius:12px;
  padding:15px 16px;overflow-x:auto;max-width:100%;font-family:"JetBrains Mono",monospace;font-size:13px;
  line-height:1.65;margin:0 0 14px;color:#c8c8d0;
  -webkit-overflow-scrolling:touch;tab-size:2;-moz-tab-size:2}
body.theme-chat .markdown pre code{display:block;background:none;padding:0;border:0;color:inherit;
  font-size:inherit;white-space:pre;word-break:normal;overflow-wrap:normal}
body.theme-chat .markdown blockquote{background:var(--green-dim);border:1px solid rgba(0,255,136,.2);
  border-radius:10px;padding:12px 15px;margin:0 0 14px;color:#bfe9d2}
body.theme-chat .markdown img{border-radius:12px;display:block;border:1px solid var(--line);margin:0 0 8px}
body.theme-chat .markdown table{border-collapse:collapse;width:100%;margin:0 0 14px;font-size:13.5px}
body.theme-chat .markdown th,body.theme-chat .markdown td{border:1px solid var(--line);padding:.4em .6em}
body.theme-chat .markdown th{background:#0d0d0f;color:var(--green)}
body.theme-chat .markdown a{color:var(--blue)}
body.theme-chat .markdown hr{border:0;height:1px;background:var(--line);margin:20px 0}
/* :::details 折叠块（终端风：可折叠块）*/
body.theme-chat .ct-details{margin:0 0 14px;border:1px solid var(--line);border-radius:8px;
  background:#0d0d0f;overflow:hidden}
body.theme-chat .ct-details>summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:10px;
  font-family:"JetBrains Mono",monospace;font-size:12px;color:var(--muted);padding:10px 14px;background:#000;
  transition:border-color .15s}
body.theme-chat .ct-details>summary::-webkit-details-marker{display:none}
body.theme-chat .ct-details>summary::before{content:"▸";color:var(--green);font-size:12px;transition:transform .18s}
body.theme-chat .ct-details[open]>summary::before{transform:rotate(90deg)}
body.theme-chat .ct-details>summary:hover{color:var(--green)}
body.theme-chat .ct-details[open]>summary{border-bottom:1px solid var(--line)}
body.theme-chat .ct-details-body{padding:13px 15px;font-size:14px}
body.theme-chat .ct-details-body>*:first-child{margin-top:0}
body.theme-chat .ct-details-body>*:last-child{margin-bottom:0}
/* :::choices 芯片（终端风：霓虹选中芯片）*/
body.theme-chat .ct-choices{display:flex;flex-wrap:wrap;gap:8px;margin:4px 0 14px}
body.theme-chat .ct-choices .ch{font-family:"JetBrains Mono",monospace;font-size:13px;padding:8px 14px;
  border:1px solid var(--line);border-radius:8px;background:#0d0d0f;color:var(--muted)}
body.theme-chat .ct-choices .ch.pick{border-color:var(--green);color:var(--green);background:var(--green-dim);
  box-shadow:0 0 14px -6px var(--green)}
body.theme-chat .ct-choices .ch.pick::before{content:"[x] "}
body.theme-chat .ct-choices .ch:not(.pick)::before{content:"[ ] ";color:var(--faint)}
/* footer */
body.theme-chat .session-foot{margin-top:56px;padding-top:22px;border-top:1px solid var(--line);
  display:flex;justify-content:space-between;align-items:center;font-family:"JetBrains Mono",monospace;
  font-size:12px;color:var(--faint)}
body.theme-chat .session-foot .brand{color:var(--green)}
`
