const COOKIE_NAME = "kyy_vip_session";
const SESSION_SECONDS = 60 * 60 * 24 * 7;
const encoder = new TextEncoder();

function html(message = "") {
  const error = message
    ? `<p class="error" role="alert">${message}</p>`
    : "";
  return `<!doctype html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#090811"><title>KYY VIP — Login</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(ellipse at 50% 0%,#241844 0%,#090811 58%);color:#f4f0ff;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}.card{width:min(100%,390px);padding:30px 24px;border:1px solid #39304f;border-radius:22px;background:rgba(18,16,29,.94);box-shadow:0 24px 80px #0008}.mark{width:58px;height:58px;margin:0 auto 16px;display:grid;place-items:center;border:1px solid #6c55a7;border-radius:18px;background:#a78bfa18;color:#c7b5ff;font-size:27px;font-weight:800;letter-spacing:-2px}.brand{text-align:center;color:#c7b5ff;font-size:12px;font-weight:800;letter-spacing:3px}.title{text-align:center;margin:8px 0 4px;font-size:25px;letter-spacing:-.7px}.sub{text-align:center;margin:0 0 24px;color:#a29bb8;font-size:13px}.field{display:block;margin:0 0 8px;color:#c8c1d8;font-size:12px;font-weight:650}input{width:100%;padding:14px 15px;border:1px solid #39304f;border-radius:12px;background:#0e0c17;color:#fff;font:inherit;outline:none}input:focus{border-color:#a78bfa;box-shadow:0 0 0 3px #a78bfa26}button{width:100%;margin-top:14px;padding:14px;border:0;border-radius:12px;background:linear-gradient(100deg,#a78bfa,#7c5be7);color:#100c1c;font:700 14px system-ui;cursor:pointer}button:active{transform:scale(.99)}.error{margin:12px 0 0;color:#ff9caf;font-size:13px;text-align:center}.foot{text-align:center;margin:20px 0 0;color:#777087;font-size:11px;letter-spacing:.8px}
</style></head><body><main class="card"><div class="mark">K</div><div class="brand">KYY VIP ACCESS</div><h1 class="title">Selamat datang</h1><p class="sub">Masukkan password untuk membuka KYY VIP</p><form method="post" action="/__kyy_login"><label class="field" for="password">PASSWORD AKSES</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="256" placeholder="Masukkan password"><button type="submit">MASUK KE KYY VIP</button></form>${error}<p class="foot">SECURE ACCESS · KYY VIP</p></main></body></html>`;
}

function response(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store, private",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      ...headers,
    },
  });
}

function toBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function signingKey(secret) {
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function makeToken(secret) {
  const expires = String(Math.floor(Date.now() / 1000) + SESSION_SECONDS);
  const key = await signingKey(secret);
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(expires));
  return `${expires}.${toBase64Url(new Uint8Array(signature))}`;
}

async function validToken(token, secret) {
  if (!token || !secret) return false;
  const [expires, encodedSignature, extra] = token.split(".");
  if (!expires || !encodedSignature || extra || !/^\d+$/.test(expires)) return false;
  if (Number(expires) <= Math.floor(Date.now() / 1000)) return false;
  try {
    const key = await signingKey(secret);
    return await crypto.subtle.verify(
      "HMAC",
      key,
      fromBase64Url(encodedSignature),
      encoder.encode(expires),
    );
  } catch {
    return false;
  }
}

function readCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";
  for (const part of cookies.split(";")) {
    const item = part.trim();
    const index = item.indexOf("=");
    if (index >= 0 && item.slice(0, index) === name) return item.slice(index + 1);
  }
  return "";
}

export default async function (request, context) {
  const url = new URL(request.url);
  const password = Netlify.env.get("KYY_SHARED_PASSWORD");
  const secret = Netlify.env.get("KYY_SESSION_SECRET");

  if (!password || !secret || secret.length < 32) {
    return response(
      "<!doctype html><html lang=\"id\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>KYY VIP setup</title><body style=\"font:16px system-ui;background:#090811;color:#f4f0ff;padding:32px\"><h1>KYY VIP belum dikonfigurasi</h1><p>Admin perlu mengisi KYY_SHARED_PASSWORD dan KYY_SESSION_SECRET di Netlify Environment Variables, lalu deploy ulang.</p></body></html>",
      503,
    );
  }

  if (url.pathname === "/__kyy_login" && request.method === "POST") {
    let submitted = "";
    try {
      const form = await request.formData();
      submitted = String(form.get("password") || "");
    } catch {
      return response(html("Permintaan login tidak valid."), 400);
    }

    const expectedHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(password)));
    const submittedHash = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(submitted)));
    let mismatch = 0;
    for (let i = 0; i < expectedHash.length; i++) mismatch |= expectedHash[i] ^ submittedHash[i];

    if (!submitted || mismatch !== 0) {
      return response(html("Password salah. Coba lagi."), 401);
    }

    const token = await makeToken(secret);
    return new Response(null, {
      status: 303,
      headers: {
        "location": "/",
        "cache-control": "no-store",
        "set-cookie": `${COOKIE_NAME}=${token}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Strict`,
      },
    });
  }

  if (url.pathname === "/__kyy_logout") {
    return new Response(null, {
      status: 303,
      headers: {
        "location": "/",
        "cache-control": "no-store",
        "set-cookie": `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`,
      },
    });
  }

  const token = readCookie(request, COOKIE_NAME);
  if (!(await validToken(token, secret))) {
    return response(html(), 200);
  }

  const upstream = await context.next();
  const headers = new Headers(upstream.headers);
  headers.set("cache-control", "private, no-store");
  headers.set("x-content-type-options", "nosniff");
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

