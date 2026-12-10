import { getStore } from "@netlify/blobs";
import { createHmac, createHash, timingSafeEqual } from "node:crypto";

export const config = { path: "/*", preferStatic: true };

const YEAR = 31536000;
const say = (text, status = 200, headers = {}) =>
  new Response(text, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", ...headers } });
const same = (a, b) => timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());
const sign = (exp, pw) => exp + "." + createHmac("sha256", pw).update(String(exp)).digest("hex");

const ERRORS = {
  403: "접근할 수 없는 주소예요.",
  404: "페이지를 찾을 수 없어요.",
  405: "지원하지 않는 요청이에요.",
  500: "문제가 생겼어요. 잠시 후 다시 열어 주세요.",
};
const errorPage = (status) =>
  new Response(`<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>${status} · Itsme Studio</title><link rel="stylesheet" href="/style.css"></head><body><main><div class="q"><h1>${status}</h1><p class="hint">${ERRORS[status]}</p></div></main><footer><img src="/logo.png" alt="Itsme Studio"></footer></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" } });

const handle = async (req) => {
  const url = new URL(req.url);
  const pw = "ismitsme"; // 관리자 비밀번호
  const cookie = /(?:^|; )admin=([^;]+)/.exec(req.headers.get("cookie") || "")?.[1] || "";
  const exp = Number(cookie.split(".")[0]);
  const admin = exp > Date.now() && same(cookie, sign(exp, pw));

  if (url.pathname === "/api/me") return say(admin ? "ok" : "no", admin ? 200 : 401);

  if (url.pathname.startsWith("/api/")) {
    if (req.method === "GET") return errorPage(403);
    if (req.method !== "POST" || req.headers.get("origin") !== url.origin) return say("잘못된 요청이에요.", 403);
    if (url.pathname === "/api/login") {
      if (!same(await req.text(), pw)) {
        await new Promise((r) => setTimeout(r, 1500));
        return say("비밀번호가 맞지 않아요.", 401);
      }
      return say("ok", 200, { "set-cookie": `admin=${sign(Date.now() + YEAR * 1000, pw)}; Path=/; Max-Age=${YEAR}; HttpOnly; Secure; SameSite=Strict` });
    }
    if (url.pathname === "/api/upload") {
      if (!admin) return say("관리자 기기가 아니에요. 다시 등록해 주세요.", 401);
      const name = (url.searchParams.get("name") || "").toLowerCase();
      if (!/^[a-z0-9_-]+$/.test(name) || ["admin", "api", "irregular-verbs"].includes(name))
        return say("쓸 수 없는 경로예요. 영문, 숫자, -, _로 다른 이름을 써 주세요.", 400);
      const html = await req.text();
      if (Buffer.byteLength(html) > 4_000_000) return say("파일이 너무 커요. 4MB까지 올릴 수 있어요.", 413);
      const store = getStore({ name: "works", consistency: "strong" });
      if ((await store.get(name)) !== null) return say("이미 있는 경로예요. 다른 이름을 써 주세요.", 409);
      await store.set(name, html);
      return say(name);
    }
    return errorPage(404);
  }

  if (req.method !== "GET" && req.method !== "HEAD") return errorPage(405);

  const name = url.pathname.replace(/^\/|\/$/g, "").toLowerCase();
  const html = /^[a-z0-9_-]+$/.test(name) ? await getStore({ name: "works", consistency: "strong" }).get(name) : null;
  return html === null ? errorPage(404) : new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
};

export default async (req) => {
  try {
    return await handle(req);
  } catch (e) {
    console.error(e);
    return errorPage(500);
  }
};
