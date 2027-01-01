// 프록시와 말하는 유일한 곳. 페어링 토큰은 여기서만 읽고, 어떤 답에도 넣지 않는다.
"use strict";

const SITES = ["https://chatgpt.com", "https://claude.ai"];
const ALIAS = /^tok_[a-z]+_[0-9a-f]{12}$/;
const NATIVE_HOST = "com.blindtokenproxy.host";
const POPUP = chrome.runtime.getURL("popup.html");

// 기본값으로는 콘텐츠 스크립트도 storage.local 을 읽을 수 있다. 그 길을 먼저 막는다.
const locked = chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

class Failure extends Error {}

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
    throw new Failure("OFFLINE");
  }
  if (!response.ok) throw new Failure(typeof data?.error === "string" ? data.error : "OFFLINE");
  return data;
}

async function protect(text) {
  if (typeof text !== "string") throw new Failure("BAD_REQUEST");
  const r = await proxy("tokenize", { text });
  const valid = typeof r.text === "string" && Array.isArray(r.replacements) && r.replacements.every((x) =>
    Number.isInteger(x.start) && Number.isInteger(x.end) && 0 <= x.start && x.start < x.end && x.end <= text.length &&
    ALIAS.test(x.alias));
  if (!valid) throw new Failure("BAD_RESPONSE");
  return { text: r.text, replacements: r.replacements.map(({ start, end, alias }) => ({ start, end, alias })) };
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
    await proxy("status", {});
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
      const result = await protect(text);
      badge(tabId, "OK", true);
      return result;
    } catch (e) {
      badge(tabId, "BLOCKED", true);
      throw e;
    }
  },
  async restoreInPage({ aliases }) {
    if (!(await settings()).domRestore) throw new Failure("DOM_RESTORE_OFF");
    return { values: await restore(aliases) };
  },
};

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
    return server(cmd);
  },
  async unpair() {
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
  const fromPage = !fromPopup && sender.tab && sender.frameId === 0 && SITES.includes(sender.origin);
  const table = fromPopup ? FROM_POPUP : fromPage ? FROM_PAGE : {};
  if (!Object.hasOwn(table, message.kind)) return false;
  table[message.kind](message, sender.tab?.id).then(
    (result) => reply({ ok: true, ...result }),
    (e) => reply({ ok: false, code: e instanceof Failure ? e.message : "INTERNAL_ERROR" }),
  );
  return true;
});
