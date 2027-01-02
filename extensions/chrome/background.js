// 프록시와 말하는 유일한 곳. 페어링 토큰은 여기서만 읽고, 어떤 답에도 넣지 않는다.
import "./bytes.js";


const SITES = ["https://chatgpt.com", "https://claude.ai"];
const ALIAS = /^tok_[a-z]+_[0-9a-f]{12}$/;
const NATIVE_HOST = "com.blindtokenproxy.host";
const POPUP = chrome.runtime.getURL("popup.html");
const IMAGE_PAGE = chrome.runtime.getURL("image_redact.html");

// 기본값으로는 콘텐츠 스크립트도 storage.local 을 읽을 수 있다. 그 길을 먼저 막는다.
const locked = chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

class Failure extends Error {}

// 애매한 번호(사업자·주문번호 모양)를 이번 대화에서만 그대로 보내는 예외. 탭마다, 글자까지 같은 값만.
// 여기 메모리에만 두고 저장하지 않는다. 이 서비스 워커가 쉬러 들어가면 사라지고, 그러면 다시 가린다.
const exceptions = new Map(); // tabId → { session, allowed: Set, offered: Set }
const forgetAll = () => exceptions.clear();
chrome.tabs.onRemoved.addListener((tabId) => exceptions.delete(tabId));

async function settings() {
  await locked;
  return { port: 8000, token: "", domRestore: false, ...(await chrome.storage.local.get(["port", "token", "domRestore"])) };
}

async function proxy(path, body) {
  const { port, token } = await settings();
  if (!token) throw new Failure("NOT_PAIRED");
  let response, data;
  try {
    response = await fetch(`http://127.0.0.1:${port}/ext/${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
      credentials: "omit", cache: "no-store", redirect: "error",
      signal: AbortSignal.timeout(8000),
    });
    data = await response.json();
  } catch {
    forgetAll();
    throw new Failure("OFFLINE");
  }
  if (!response.ok) throw new Failure(typeof data?.error === "string" ? data.error : "OFFLINE");
  return data;
}

async function protect(text, tabId) {
  if (typeof text !== "string") throw new Failure("BAD_REQUEST");
  const kept = exceptions.get(tabId);
  const allow = [...(kept?.allowed ?? [])].filter((v) => text.includes(v));
  const r = await proxy("tokenize", allow.length ? { text, allow, session: kept.session } : { text });
  const spot = (x) => Number.isInteger(x.start) && Number.isInteger(x.end) && 0 <= x.start && x.start < x.end &&
    x.end <= text.length && ALIAS.test(x.alias);
  const valid = typeof r.text === "string" && Array.isArray(r.replacements) && r.replacements.every(spot) &&
    Array.isArray(r.gray_zone) && r.gray_zone.every(spot) && typeof r.session === "string";
  if (!valid) throw new Failure("BAD_RESPONSE");
  const gray = [...new Set(r.gray_zone.map(({ start, end }) => text.slice(start, end)))];
  // 확인하는 사이 새로고침이나 서버 끄기로 지워졌으면 옛 예외를 되살리지 않는다.
  const now = exceptions.get(tabId);
  const allowed = now?.session === r.session ? now.allowed : new Set();
  if (gray.length || allowed.size) exceptions.set(tabId, { session: r.session, allowed, offered: new Set(gray) });
  else exceptions.delete(tabId);
  return { text: r.text, replacements: r.replacements.map(({ start, end, alias }) => ({ start, end, alias })), gray };
}

async function restore(aliases) {
  const wanted = (Array.isArray(aliases) ? aliases : []).filter((a) => ALIAS.test(a)).slice(0, 50);
  return wanted.length ? (await proxy("restore", { aliases: wanted })).values : {};
}

// 서버를 켜고 끄는 호스트에는 정해진 세 마디만 보내고, 돌아온 것도 아는 칸만 쓴다.
async function server(cmd) {
  if (!["start", "stop", "status"].includes(cmd)) throw new Failure("BAD_REQUEST");
  let r;
  try {
    r = await chrome.runtime.sendNativeMessage(NATIVE_HOST, { cmd });
  } catch (e) {
    const why = String(e?.message);
    throw new Failure(/not found/i.test(why) ? "NOT_INSTALLED" : /forbidden/i.test(why) ? "FORBIDDEN" : "HOST_FAILED");
  }
  return {
    running: r?.running === true, managed: r?.managed === true,
    port: Number.isInteger(r?.port) ? r.port : null,
    error: typeof r?.error === "string" && /^[A-Z_]{1,40}$/.test(r.error) ? r.error : null,
  };
}

function badge(tabId, code, editor) {
  const [text, color, title] =
    code !== "OK" ? ["!", "#c62828", "보호할 수 없어 전송을 막고 있습니다. 눌러서 확인하세요."]
    : !editor ? ["?", "#b26a00", "이 화면의 입력창을 알아보지 못했습니다. 보호되지 않을 수 있습니다."]
    : ["ON", "#2e7d32", "보내기 전에 개인정보를 토큰으로 바꿉니다."];
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  chrome.action.setTitle({ tabId, title }).catch(() => {});
}

async function status() {
  try {
    const { session } = await proxy("status", {});
    for (const [tabId, kept] of exceptions) if (kept.session !== session) exceptions.delete(tabId); // 서버를 껐다 켰다
    return "OK";
  } catch (e) {
    return e instanceof Failure ? e.message : "OFFLINE";
  }
}

// 웹 페이지 안의 content.js 가 부를 수 있는 것. 원문은 사용자가 직접 켠 경우에만 나간다.
const FROM_PAGE = {
  async status({ editor }, tabId) {
    const code = await status();
    badge(tabId, code, Boolean(editor));
    return { code, domRestore: (await settings()).domRestore };
  },
  async protect({ text }, tabId) {
    try {
      const result = await protect(text, tabId);
      badge(tabId, "OK", true);
      return result;
    } catch (e) {
      badge(tabId, "BLOCKED", true);
      throw e;
    }
  },
  // 방금 이 탭에서 애매하다고 나온 값만 받는다. 주민번호나 카드번호는 여기에 올 수 없고, 서버도 다시 거부한다.
  async allowGray({ value }, tabId) {
    const kept = exceptions.get(tabId);
    if (typeof value !== "string" || !kept?.offered.has(value) || kept.allowed.size >= 20) {
      throw new Failure("EXCEPTION_NOT_ALLOWED");
    }
    kept.allowed.add(value);
    return {};
  },
  // 새 문서(새로고침 포함)이거나 다른 대화로 옮겼다.
  async forgetGray(_, tabId) {
    exceptions.delete(tabId);
    return {};
  },
  // 사진은 여기로 오지 않는다. 어느 탭의 일인지만 적어 두고, 사진은 확인 창이 그 탭에서 직접 가져간다.
  async openImages({ job }, tabId, { origin, frameId }) {
    if (typeof job !== "string" || !/^[0-9a-f-]{36}$/.test(job)) throw new Failure("BAD_REQUEST");
    const now = Date.now();
    for (const [id, old] of jobs) if (now - old.createdAt > JOB_TTL) jobs.delete(id);
    jobs.set(job, { job_id: job, tabId, frameId, origin, createdAt: now });
    try {
      await chrome.windows.create({ url: `${IMAGE_PAGE}#${job}`, type: "popup", width: 980, height: 860 });
    } catch {
      jobs.delete(job);
      throw new Failure("WINDOW_FAILED");
    }
    return {};
  },
  async restoreInPage({ aliases }) {
    if (!(await settings()).domRestore) throw new Failure("DOM_RESTORE_OFF");
    return { values: await restore(aliases) };
  },
};

// ---- 사진 ----

const JOB_TTL = 10 * 60 * 1000;
const jobs = new Map(); // job_id → { job_id, tabId, frameId, origin, createdAt }. 사진은 없다

// 사진 확인 창만 부를 수 있는 것. 한 번 가져가면 지운다.
const FROM_IMAGE_PAGE = {
  async claimJob({ job }) {
    const found = jobs.get(job);
    jobs.delete(job);
    if (!found || Date.now() - found.createdAt > JOB_TTL) throw new Failure("JOB_EXPIRED");
    return { job: found };
  },
};

function readMeta(header) {
  const meta = JSON.parse(atob((header ?? "").replaceAll("-", "+").replaceAll("_", "/")));
  const whole = (n) => Number.isInteger(n) && n >= 0;
  const valid = whole(meta.width) && whole(meta.height) && meta.metadata_removed === true && meta.ocr?.status === "ok" &&
    Array.isArray(meta.boxes) && meta.boxes.every((b) =>
      [b.x, b.y, b.w, b.h].every(whole) && /^[a-z]{1,10}$/.test(b.type) && typeof b.locked === "boolean");
  if (!valid) throw new Failure("BAD_RESPONSE");
  return { width: meta.width, height: meta.height, korean: meta.ocr.korean === true, reduced: meta.ocr.reduced === true,
    boxes: meta.boxes.map(({ x, y, w, h, type, locked }) => ({ x, y, w, h, type, locked })) };
}

async function redactImage(bytes) {
  const { port, token } = await settings();
  if (!token) throw new Failure("NOT_PAIRED");
  const form = new FormData();
  form.append("image", new Blob([bytes]), "image");
  let response;
  try {
    response = await fetch(`http://127.0.0.1:${port}/ext/redact-image`, {
      method: "POST", headers: { Authorization: `Bearer ${token}` }, body: form,
      credentials: "omit", cache: "no-store", redirect: "error", signal: AbortSignal.timeout(29500),
    });
    if (response.ok && response.headers.get("content-type") === "image/png") {
      return { meta: readMeta(response.headers.get("x-btp-meta")), png: new Uint8Array(await response.arrayBuffer()) };
    }
    const code = (await response.json())?.error;
    throw new Failure(typeof code === "string" && /^[A-Z_]{1,40}$/.test(code) ? code : "OFFLINE");
  } catch (e) {
    throw e instanceof Failure ? e : new Failure("OFFLINE");
  }
}

// 확인 창이 사진 한 장을 보내면 프록시에 묻고 돌려준다. 바이트는 이 함수 안에만 있다.
chrome.runtime.onConnect.addListener((port) => {
  if (port.sender?.id !== chrome.runtime.id || port.sender.url?.split("#")[0] !== IMAGE_PAGE || port.name !== "redact") {
    return port.disconnect();
  }
  const collect = btpBytes.collector();
  port.onMessage.addListener(async (message) => {
    if (message.ping) return; // 이 서비스 워커가 기다리는 동안 꺼지지 않게 한다
    try {
      const bytes = collect(message);
      if (!bytes) return;
      const { meta, png } = await redactImage(bytes);
      btpBytes.send(port, png, { meta });
    } catch (e) {
      try { port.postMessage({ error: e instanceof Failure ? e.message : "INTERNAL_ERROR" }); } catch { /* 창이 닫혔다 */ }
    }
  });
});

// 팝업만 부를 수 있는 것.
const FROM_POPUP = {
  async state() {
    const { port, token, domRestore } = await settings();
    return { code: await status(), paired: Boolean(token), port, domRestore };
  },
  async pair({ port, token }) {
    if (!Number.isInteger(port) || port < 1 || port > 65535 || typeof token !== "string" || token.length < 32) {
      throw new Failure("BAD_REQUEST");
    }
    await locked;
    await chrome.storage.local.set({ port, token });
    return { code: await status() };
  },
  async server({ cmd }) {
    if (cmd === "stop") forgetAll();
    return server(cmd);
  },
  async unpair() {
    forgetAll();
    await chrome.storage.local.remove(["token", "domRestore"]);
    return {};
  },
  async setDomRestore({ on }) {
    await chrome.storage.local.set({ domRestore: on === true });
    return {};
  },
  async reveal({ aliases }) {
    return { values: await restore(aliases) };
  },
};

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || typeof message?.kind !== "string") return false;
  const fromPopup = sender.url === POPUP;
  const fromImages = sender.url?.split("#")[0] === IMAGE_PAGE;
  const fromPage = !fromPopup && !fromImages && sender.tab && sender.frameId === 0 && SITES.includes(sender.origin);
  const table = fromPopup ? FROM_POPUP : fromImages ? FROM_IMAGE_PAGE : fromPage ? FROM_PAGE : {};
  if (!Object.hasOwn(table, message.kind)) return false;
  table[message.kind](message, sender.tab?.id, sender).then(
    (result) => reply({ ok: true, ...result }),
    (e) => reply({ ok: false, code: e instanceof Failure ? e.message : "INTERNAL_ERROR" }),
  );
  return true;
});
