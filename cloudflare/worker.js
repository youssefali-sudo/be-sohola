/**
 * BeSohola API — Cloudflare Worker + D1
 * Required binding: DB (D1 database)
 * Required variable: APP_ORIGIN (the exact frontend origin when frontend is hosted separately)
 */
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
});
const uid = () => crypto.randomUUID();
const enc = new TextEncoder();
const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const digest = async (value) => hex(await crypto.subtle.digest("SHA-256", enc.encode(value)));
const randomToken = () => {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
};
async function passwordHash(password, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 210000, hash: "SHA-256" }, key, 256);
  return `pbkdf2:${hex(salt)}:${hex(bits)}`;
}
async function verifyPassword(password, stored) {
  const [scheme, saltHex, expected] = (stored || "").split(":");
  if (scheme !== "pbkdf2" || !saltHex || !expected) return false;
  const salt = new Uint8Array(saltHex.match(/.{2}/g).map((x) => parseInt(x, 16)));
  const actual = await passwordHash(password, salt);
  return actual.split(":")[2] === expected;
}
function cookieValue(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const part = cookie.split(";").map((x) => x.trim()).find((x) => x.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : null;
}
const sessionCookie = (token, maxAge = 60 * 60 * 24 * 30) =>
  `bs_session=${token}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=${maxAge}`;
const clearCookie = "bs_session=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0";
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = env.APP_ORIGIN || new URL(request.url).origin;
  const headers = { "Vary": "Origin" };
  if (origin && origin === allowed) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Access-Control-Allow-Credentials"] = "true";
    headers["Access-Control-Allow-Headers"] = "Content-Type";
    headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, DELETE, OPTIONS";
  }
  return headers;
}
async function bodyJson(request) {
  const raw = await request.text();
  if (raw.length > 32000) throw new Error("حجم الطلب كبير");
  return raw ? JSON.parse(raw) : {};
}
async function currentUser(request, env) {
  const token = cookieValue(request, "bs_session");
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id, u.full_name, u.email, u.role, u.profile_complete FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id_hash=? AND s.expires_at > datetime('now')"
  ).bind(await digest(token)).first();
  return row || null;
}
async function createSession(userId, env) {
  const token = randomToken();
  await env.DB.prepare("INSERT INTO sessions (id_hash,user_id,expires_at) VALUES (?,?,datetime('now','+30 days'))")
    .bind(await digest(token), userId).run();
  return token;
}
async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  if (request.method === "GET" && path === "/health") return json({ ok: true, service: "be-sohola-api" });

  const oauthStart = path === "/auth/oauth/google" ? "google" : path === "/auth/oauth/github" ? "github" : null;
  if (request.method === "GET" && oauthStart) {
    const provider = oauthStart;
    const clientId = provider === "google" ? env.GOOGLE_CLIENT_ID : env.GITHUB_CLIENT_ID;
    if (!clientId) return json({ error: "تسجيل الدخول بهذا المزود غير مُعد بعد" }, 503);
    const state = randomToken();
    await env.DB.prepare("INSERT INTO oauth_states (state_hash,provider,expires_at) VALUES (?,?,datetime('now','+10 minutes'))")
      .bind(await digest(state), provider).run();
    const redirectUri = new URL("/auth/oauth/" + provider + "/callback", url.origin).toString();
    const authUrl = provider === "google"
      ? new URL("https://accounts.google.com/o/oauth2/v2/auth")
      : new URL("https://github.com/login/oauth/authorize");
    authUrl.searchParams.set("client_id", clientId);
    authUrl.searchParams.set("redirect_uri", redirectUri);
    authUrl.searchParams.set("state", state);
    if (provider === "google") {
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("scope", "openid email profile");
    } else {
      authUrl.searchParams.set("scope", "read:user user:email");
    }
    return Response.redirect(authUrl.toString(), 302);
  }
  const oauthCallback = path === "/auth/oauth/google/callback" ? "google" : path === "/auth/oauth/github/callback" ? "github" : null;
  if (request.method === "GET" && oauthCallback) {
    const provider = oauthCallback;
    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code || !state) return json({ error: "بيانات تسجيل الدخول غير مكتملة" }, 400);
    const stateHash = await digest(state);
    const savedState = await env.DB.prepare("SELECT provider FROM oauth_states WHERE state_hash=? AND provider=? AND expires_at>datetime('now')")
      .bind(stateHash, provider).first();
    await env.DB.prepare("DELETE FROM oauth_states WHERE state_hash=?").bind(stateHash).run();
    if (!savedState) return json({ error: "انتهت صلاحية محاولة تسجيل الدخول، حاول مجددًا" }, 400);
    const redirectUri = new URL("/auth/oauth/" + provider + "/callback", url.origin).toString();
    let email = "", displayName = "", avatarUrl = "";
    if (provider === "google") {
      const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirectUri, grant_type: "authorization_code" })
      });
      const tokenData = await tokenResponse.json();
      if (!tokenResponse.ok || !tokenData.access_token) return json({ error: "تعذر التحقق من حساب Google" }, 401);
      const profileResponse = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", { headers: { authorization: "Bearer " + tokenData.access_token } });
      const profile = await profileResponse.json();
      email = String(profile.email || "").toLowerCase();
      displayName = String(profile.name || "");
      avatarUrl = String(profile.picture || "");
    } else {
      const tokenResponse = await fetch("https://github.com/login/oauth/access_token", {
        method: "POST", headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code, redirect_uri: redirectUri })
      });
      const tokenData = await tokenResponse.json();
      if (!tokenResponse.ok || !tokenData.access_token) return json({ error: "تعذر التحقق من حساب GitHub" }, 401);
      const headers = { authorization: "Bearer " + tokenData.access_token, accept: "application/vnd.github+json", "user-agent": "BeSohola" };
      const profileResponse = await fetch("https://api.github.com/user", { headers });
      const profile = await profileResponse.json();
      displayName = String(profile.name || profile.login || "");
      avatarUrl = String(profile.avatar_url || "");
      email = String(profile.email || "").toLowerCase();
      if (!email) {
        const emailsResponse = await fetch("https://api.github.com/user/emails", { headers });
        const emails = await emailsResponse.json();
        email = String((Array.isArray(emails) ? emails.find((x) => x.primary && x.verified) || emails.find((x) => x.verified) : null)?.email || "").toLowerCase();
      }
    }
    if (!email || !email.includes("@")) return json({ error: "لم نستطع الحصول على بريد موثق من الحساب. اجعل بريدك متاحًا ثم حاول مجددًا." }, 400);
    let user = await env.DB.prepare("SELECT id,profile_complete FROM users WHERE email=?").bind(email).first();
    if (!user) {
      const id = uid();
      const dummyPassword = await passwordHash(randomToken());
      await env.DB.prepare("INSERT INTO users (id,full_name,email,password_hash,avatar_url,oauth_provider,profile_complete) VALUES (?,?,?,?,?,?,0)")
        .bind(id, displayName || email.split("@")[0], email, dummyPassword, avatarUrl || null, provider).run();
      user = { id, profile_complete: 0 };
    }
    const token = await createSession(user.id, env);
    const destination = new URL(env.APP_ORIGIN || "/", url.origin);
    if (!user.profile_complete) destination.searchParams.set("complete-profile", "1");
    return new Response(null, { status: 302, headers: { location: destination.toString(), "Set-Cookie": sessionCookie(token) } });
  }
  if (request.method === "POST" && path === "/auth/profile") {
    const user = await currentUser(request, env);
    if (!user) return json({ error: "سجّل الدخول أولًا" }, 401);
    const data = await bodyJson(request);
    const fullName = String(data.fullName || "").trim();
    const phone = String(data.phone || "").trim();
    const age = Number(data.age);
    const country = String(data.country || "").trim();
    const governorate = String(data.governorate || "").trim();
    const category = String(data.category || "").trim();
    if (fullName.length < 2 || fullName.length > 80) return json({ error: "اكتب الاسم بشكل صحيح" }, 400);
    if (!/^\+?[0-9\s()-]{8,20}$/.test(phone)) return json({ error: "رقم الهاتف غير صحيح" }, 400);
    if (!Number.isInteger(age) || age < 13 || age > 100) return json({ error: "العمر يجب أن يكون بين 13 و100 سنة" }, 400);
    if (!country || country.length > 80 || !governorate || governorate.length > 80 || !category || category.length > 80) return json({ error: "أكمل الدولة والمحافظة والفئة" }, 400);
    await env.DB.prepare("UPDATE users SET full_name=?,phone=?,age=?,country=?,governorate=?,category=?,religion=?,profile_complete=1,updated_at=datetime('now') WHERE id=?")
      .bind(fullName, phone, age, country, governorate, category, data.religion ? String(data.religion).slice(0, 60) : null, user.id).run();
    return json({ ok: true });
  }
  if (request.method === "POST" && path === "/auth/register") {
    const data = await bodyJson(request);
    const fullName = String(data.fullName || "").trim();
    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");
    const phone = String(data.phone || "").trim();
    const age = Number(data.age);
    const country = String(data.country || "").trim();
    const governorate = String(data.governorate || "").trim();
    const category = String(data.category || "").trim();
    if (fullName.length < 2 || fullName.length > 80) return json({ error: "اكتب اسمًا صحيحًا" }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 190) return json({ error: "البريد الإلكتروني غير صحيح" }, 400);
    if (!/^\+?[0-9\s()-]{8,20}$/.test(phone)) return json({ error: "رقم الهاتف غير صحيح" }, 400);
    if (!Number.isInteger(age) || age < 13 || age > 100) return json({ error: "العمر يجب أن يكون بين 13 و100 سنة" }, 400);
    if (!country || !governorate || !category) return json({ error: "أكمل الدولة والمحافظة والفئة" }, 400);
    if (password.length < 10 || password.length > 128) return json({ error: "كلمة المرور يجب أن تكون 10 أحرف على الأقل" }, 400);
    const id = uid();
    try {
      await env.DB.prepare("INSERT INTO users (id,full_name,email,password_hash,phone,age,country,governorate,category,religion,profile_complete) VALUES (?,?,?,?,?,?,?,?,?,?,1)")
        .bind(id, fullName, email, await passwordHash(password), phone, age, country, governorate, category, data.religion ? String(data.religion).slice(0, 60) : null).run();
    } catch {
      return json({ error: "هذا البريد مسجل بالفعل" }, 409);
    }
    const token = await createSession(id, env);
    return json({ user: { id, fullName, email, role: "student" } }, 201, { "Set-Cookie": sessionCookie(token) });
  }
  if (request.method === "POST" && path === "/auth/login") {
    const data = await bodyJson(request);
    const email = String(data.email || "").trim().toLowerCase();
    const password = String(data.password || "");
    const user = await env.DB.prepare("SELECT id,full_name,email,role,password_hash FROM users WHERE email=?").bind(email).first();
    if (!user || !(await verifyPassword(password, user.password_hash))) return json({ error: "البريد أو كلمة المرور غير صحيحة" }, 401);
    const token = await createSession(user.id, env);
    return json({ user: { id: user.id, fullName: user.full_name, email: user.email, role: user.role } }, 200, { "Set-Cookie": sessionCookie(token) });
  }
  if (request.method === "POST" && path === "/auth/logout") {
    const token = cookieValue(request, "bs_session");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE id_hash=?").bind(await digest(token)).run();
    return json({ ok: true }, 200, { "Set-Cookie": clearCookie });
  }
  if (request.method === "GET" && path === "/auth/me") {
    const user = await currentUser(request, env);
    return user ? json({ user }) : json({ user: null }, 200);
  }
  if (request.method === "GET" && path === "/courses") {
    const rows = await env.DB.prepare(
      "SELECT c.id,c.title,c.description,c.category,c.price_cents,c.currency,c.cover_url,c.created_at,u.full_name AS creator_name,(SELECT COUNT(*) FROM lessons l WHERE l.course_id=c.id) AS lessons_count FROM courses c JOIN users u ON u.id=c.creator_id WHERE c.status='published' ORDER BY c.created_at DESC LIMIT 60"
    ).all();
    return json({ courses: rows.results || [] });
  }
  const user = await currentUser(request, env);
  if (request.method === "POST" && path === "/courses") {
    if (!user) return json({ error: "سجّل الدخول أولًا" }, 401);
    const data = await bodyJson(request);
    const title = String(data.title || "").trim();
    if (title.length < 3 || title.length > 120) return json({ error: "عنوان الكورس غير صحيح" }, 400);
    const price = Number(data.priceCents || 0);
    if (!Number.isSafeInteger(price) || price < 0) return json({ error: "السعر غير صحيح" }, 400);
    const id = uid();
    await env.DB.prepare("INSERT INTO courses (id,creator_id,title,description,category,price_cents,cover_url,status) VALUES (?,?,?,?,?,?,?,'draft')")
      .bind(id, user.id, title, String(data.description || "").slice(0, 5000), String(data.category || "عام").slice(0, 60), price, data.coverUrl ? String(data.coverUrl).slice(0, 1000) : null).run();
    return json({ id, status: "draft" }, 201);
  }
  if (request.method === "GET" && path === "/me/courses") {
    if (!user) return json({ error: "سجّل الدخول أولًا" }, 401);
    const rows = await env.DB.prepare("SELECT id,title,description,category,price_cents,currency,cover_url,status,created_at FROM courses WHERE creator_id=? ORDER BY created_at DESC").bind(user.id).all();
    return json({ courses: rows.results || [] });
  }
  const publishMatch = path.match(/^\/courses\/([\w-]+)\/publish$/);
  if (request.method === "POST" && publishMatch) {
    if (!user) return json({ error: "سجّل الدخول أولًا" }, 401);
    const result = await env.DB.prepare("UPDATE courses SET status='published',updated_at=datetime('now') WHERE id=? AND creator_id=? AND EXISTS (SELECT 1 FROM lessons WHERE course_id=?)")
      .bind(publishMatch[1], user.id, publishMatch[1]).run();
    if (!result.meta?.changes) return json({ error: "أضف درسًا واحدًا على الأقل أو تأكد من ملكية الكورس" }, 400);
    return json({ ok: true });
  }
  const lessonsMatch = path.match(/^\/courses\/([\w-]+)\/lessons$/);
  if (request.method === "POST" && lessonsMatch) {
    if (!user) return json({ error: "سجّل الدخول أولًا" }, 401);
    const course = await env.DB.prepare("SELECT id FROM courses WHERE id=? AND creator_id=?").bind(lessonsMatch[1], user.id).first();
    if (!course) return json({ error: "الكورس غير موجود أو لا تملك صلاحية تعديله" }, 404);
    const data = await bodyJson(request);
    const title = String(data.title || "").trim();
    if (!title || title.length > 160) return json({ error: "عنوان الدرس غير صحيح" }, 400);
    const nextPosition = await env.DB.prepare("SELECT COALESCE(MAX(position), -1) + 1 AS next_position FROM lessons WHERE course_id=?").bind(lessonsMatch[1]).first();
    const position = Number.isInteger(Number(data.position)) && data.position !== undefined ? Number(data.position) : Number(nextPosition?.next_position || 0);
    if (!Number.isSafeInteger(position) || position < 0) return json({ error: "ترتيب الدرس غير صحيح" }, 400);
    const id = uid();
    await env.DB.prepare("INSERT INTO lessons (id,course_id,title,description,position,video_url,duration_seconds) VALUES (?,?,?,?,?,?,?)")
      .bind(id, lessonsMatch[1], title, String(data.description || "").slice(0, 3000), position, data.videoUrl ? String(data.videoUrl).slice(0, 2000) : null, Math.max(0, Number(data.durationSeconds || 0))).run();
    return json({ id }, 201);
  }
  const courseMatch = path.match(/^\/courses\/([\w-]+)$/);
  if (request.method === "GET" && courseMatch) {
    const course = await env.DB.prepare("SELECT c.*,u.full_name AS creator_name FROM courses c JOIN users u ON u.id=c.creator_id WHERE c.id=?").bind(courseMatch[1]).first();
    if (!course) return json({ error: "الكورس غير موجود" }, 404);
    if (course.status !== "published" && (!user || user.id !== course.creator_id)) return json({ error: "الكورس غير متاح" }, 404);
    const lessons = await env.DB.prepare("SELECT id,title,description,position,video_url,duration_seconds FROM lessons WHERE course_id=? ORDER BY position").bind(course.id).all();
    return json({ course, lessons: lessons.results || [] });
  }
  return json({ error: "المسار غير موجود" }, 404);
}
export default {
  async fetch(request, env) {
    const headers = corsHeaders(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers });
    try {
      const response = await route(request, env);
      const merged = new Headers(response.headers);
      for (const [key, value] of Object.entries(headers)) merged.set(key, value);
      return new Response(response.body, { status: response.status, headers: merged });
    } catch (error) {
      return json({ error: "حدث خطأ داخلي" }, 500, headers);
    }
  }
};
