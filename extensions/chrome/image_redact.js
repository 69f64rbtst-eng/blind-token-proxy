// 사진 확인 창. 원본은 이 창의 메모리에만 있고, 나가는 것은 상자를 칠해 새로 만든 PNG 뿐이다.
// 웹 페이지가 아닌 확장의 창이라 ChatGPT·Claude 의 스크립트가 들여다보거나 누를 수 없다.
"use strict";

const COVER = "#111111";
const TTL = 10 * 60 * 1000;
const MAX_PIXELS = 25e6;
const KIND = { rrn: "주민번호", card: "카드", phone: "전화", acct: "계좌·번호", email: "이메일", num: "긴 번호", manual: "직접 가림" };
// 사진 자체를 받을 수 없는 경우. 직접 가려도 첨부하지 않는다.
const REFUSED = {
  UNSUPPORTED_IMAGE: "PNG·JPEG·WEBP 사진만 받을 수 있습니다.", ANIMATED_IMAGE: "움직이는 사진은 받을 수 없습니다.",
  TOO_MANY_PIXELS: "사진이 너무 큽니다. 줄여서 다시 올리세요.", TOO_LARGE: "사진 파일이 너무 큽니다. 줄여서 다시 올리세요.",
  UNREADABLE_IMAGE: "깨진 사진입니다.",
};
// 자동 검사만 못 한 경우. 사람이 직접 가릴 수 있다.
const UNCHECKED = {
  OFFLINE: "서버가 꺼져 있습니다.", NOT_PAIRED: "확장이 서버와 연결되지 않았습니다.", UNAUTHORIZED: "페어링 토큰이 맞지 않습니다.",
  IMAGE_NOT_INSTALLED: "사진 기능이 설치되지 않았습니다.", OCR_NOT_INSTALLED: "글자 인식기가 설치되지 않았습니다.",
  OCR_TIMEOUT: "글자를 읽는 데 너무 오래 걸렸습니다.", OCR_BUSY: "다른 사진을 읽는 중입니다.", OCR_FAILED: "글자 인식기가 멈췄습니다.",
  TOO_MANY_ITEMS: "글자가 너무 많습니다.", PROXY_SHUTTING_DOWN: "서버가 종료하는 중입니다.", PROXY_PAUSED: "프록시가 비상 정지 상태입니다.",
};
const $ = (id) => document.getElementById(id);
const view = $("view");
const urls = new Set();
let items = []; // { bytes, base, original, boxes, shown, auto, korean, refused, seen, ack }
let at = 0;
let tab = null; // 원래 탭으로 이어진 통로. 끊기면 null
let busy = true;
let drag = null;
let expired = false;

function status(text, kind = "") {
  $("status").textContent = text;
  $("status").className = kind;
}

// ---- 사진 풀고 그리기 ----

function sniff(b) {
  const head = String.fromCharCode(...b.subarray(0, 12));
  return head.startsWith("\x89PNG\r\n\x1a\n") || head.startsWith("\xff\xd8\xff") || (head.startsWith("RIFF") && head.endsWith("WEBP"));
}

// 회전 정보를 적용해 첫 장만 푼다.
const decode = (bytes) => createImageBitmap(new Blob([bytes]), { imageOrientation: "from-image" });

function draw(canvas, item, extra = null) {
  canvas.width = item.base.width;
  canvas.height = item.base.height;
  const g = canvas.getContext("2d", { alpha: false });
  g.fillStyle = "#ffffff"; // 투명한 곳 아래 숨은 것이 비치지 않게 흰 종이부터 깐다
  g.fillRect(0, 0, canvas.width, canvas.height);
  g.drawImage(item.base, 0, 0);
  for (const { x, y, w, h } of item.shown) { // 사람이 다시 보이게 한 자리
    g.fillStyle = "#ffffff";
    g.fillRect(x, y, w, h);
    g.drawImage(item.original, x, y, w, h, x, y, w, h);
  }
  g.fillStyle = COVER;
  for (const { x, y, w, h } of extra ? [...item.boxes, extra] : item.boxes) g.fillRect(x, y, w, h);
  return g;
}

function paint(extra = null) {
  const item = items[at];
  if (!item?.base) {
    view.width = view.height = 1;
    return;
  }
  const g = draw(view, item, extra);
  g.fillStyle = "#ffffff"; // 번호는 화면에만 보인다. 내보낼 때는 새로 그린다
  g.textBaseline = "middle";
  item.boxes.forEach((b, i) => {
    g.font = `${Math.max(12, Math.min(28, b.h * 0.6))}px system-ui`;
    g.fillText(String(i + 1), b.x + 4, b.y + b.h / 2);
  });
}

// 새 캔버스에 픽셀로 구워 PNG 로 만든다. 픽셀과 관계없는 칸은 모두 뺀다.
async function bake(item) {
  const canvas = document.createElement("canvas");
  draw(canvas, item);
  const blob = await new Promise((done) => canvas.toBlob(done, "image/png"));
  canvas.width = canvas.height = 0;
  if (!blob) throw new Error("ENCODE_FAILED");
  const png = new Uint8Array(await blob.arrayBuffer());
  const keep = [png.subarray(0, 8)];
  for (let i = 8; i + 8 <= png.length;) {
    const size = 12 + new DataView(png.buffer, i, 4).getUint32(0);
    if (["IHDR", "IDAT", "IEND"].includes(String.fromCharCode(...png.subarray(i + 4, i + 8)))) keep.push(png.subarray(i, i + size));
    i += size;
  }
  return new Uint8Array(await new Blob(keep).arrayBuffer());
}

// ---- 화면 ----

function show() {
  const item = items[at];
  item.seen = true;
  paint();
  $("tools").hidden = false;
  $("where").textContent = `사진 ${at + 1} / ${items.length}`;
  $("prev").disabled = at === 0;
  $("next").disabled = at === items.length - 1;
  $("ackRow").hidden = Boolean(item.refused) || item.auto;
  $("ack").checked = item.ack;
  $("boxes").replaceChildren(...item.boxes.map((box, i) => {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = `${i + 1}. ${KIND[box.type] ?? "번호"} ✕`;
    button.title = "이 상자를 지우고 다시 보이게 합니다";
    button.addEventListener("click", () => remove(item, box, button));
    row.append(button);
    return row;
  }));
  if (item.refused) status(`이 사진은 첨부하지 않습니다. ${item.refused}`, "bad");
  else if (!item.auto) status(`자동으로 검사하지 못했습니다. ${item.why} 가릴 곳을 직접 드래그하세요. 위치 정보 같은 숨은 정보는 지워집니다.`, "bad");
  else status(`${item.boxes.length ? `${item.boxes.length}곳을 가렸습니다.` : "찾은 개인정보가 없습니다."} 빠진 곳이 없는지 확인하세요.` +
    (item.korean ? "" : " 지금 깔린 인식기는 한글을 읽지 못합니다.") +
    (item.reduced ? " 큰 사진이라 줄여서 읽었습니다. 작은 글씨를 직접 확인하세요." : ""), item.korean && !item.reduced ? "ok" : "");
  buttons();
}

function buttons() {
  const usable = items.filter((i) => !i.refused);
  const ready = !busy && usable.length > 0 && items.every((i) => i.seen && (i.refused || i.auto || i.ack));
  $("download").disabled = !ready;
  $("attach").disabled = !ready || !tab;
  if (!busy && !ready && usable.length && items.some((i) => !i.seen)) $("status").textContent += " 나머지 사진도 확인해야 첨부할 수 있습니다.";
}

async function remove(item, box, button) {
  if (box.locked && !box.warned) {
    box.warned = true;
    button.className = "sure";
    button.textContent = `${KIND[box.type]}입니다. 정말 보이게 하려면 한 번 더 누르세요`;
    return;
  }
  if (box.type !== "manual") {
    try {
      item.original ??= await decode(item.bytes);
    } catch {
      return status("원본을 다시 읽지 못해 상자를 지울 수 없습니다.", "bad");
    }
    if (item.original.width !== item.base.width || item.original.height !== item.base.height) {
      return status("원본과 크기가 달라 상자를 지울 수 없습니다.", "bad");
    }
    item.shown.push(box);
  }
  item.boxes = item.boxes.filter((b) => b !== box);
  show();
}

function point(event) {
  const r = view.getBoundingClientRect();
  const clamp = (v, max) => Math.max(0, Math.min(max, v));
  return [clamp((event.clientX - r.left) * view.width / r.width, view.width), clamp((event.clientY - r.top) * view.height / r.height, view.height)];
}

function dragged(event) {
  const [x, y] = point(event);
  const left = Math.floor(Math.min(x, drag[0]));
  const top = Math.floor(Math.min(y, drag[1]));
  return { x: left, y: top, w: Math.ceil(Math.max(x, drag[0])) - left, h: Math.ceil(Math.max(y, drag[1])) - top, type: "manual" };
}

view.addEventListener("pointerdown", (event) => {
  if (busy || !items[at]?.base || event.button !== 0) return;
  drag = point(event);
  view.setPointerCapture(event.pointerId);
});
let frame = 0;
view.addEventListener("pointermove", (event) => {
  if (!drag || frame) return;
  frame = requestAnimationFrame(() => {
    frame = 0;
    if (drag) paint(dragged(event));
  });
});
view.addEventListener("pointerup", (event) => {
  if (!drag) return;
  const box = dragged(event);
  drag = null;
  if (box.w >= 4 && box.h >= 4) items[at].boxes.push(box);
  show();
});
view.addEventListener("pointercancel", () => { drag = null; paint(); });
$("prev").addEventListener("click", () => { at -= 1; show(); });
$("next").addEventListener("click", () => { at += 1; show(); });
$("ack").addEventListener("change", () => { items[at].ack = $("ack").checked; buttons(); });

// ---- 프록시에 묻기 ----

function redact(bytes) {
  return new Promise((done) => {
    const port = chrome.runtime.connect({ name: "redact" });
    const ping = setInterval(() => port.postMessage({ ping: true }), 10000);
    const finish = (result) => { clearInterval(ping); port.disconnect(); done(result); };
    const collect = btpBytes.collector(128 * 1024 * 1024);
    port.onDisconnect.addListener(() => { clearInterval(ping); done({ error: "OFFLINE" }); });
    port.onMessage.addListener((message) => {
      if (message.error) return finish({ error: message.error });
      try {
        const png = collect(message);
        if (png) finish({ png, meta: message.meta });
      } catch {
        finish({ error: "OCR_FAILED" });
      }
    });
    btpBytes.send(port, bytes);
  });
}

async function prepare(bytes) {
  const item = { bytes, base: null, original: null, boxes: [], shown: [], auto: false, korean: false, reduced: false, refused: "", why: "", seen: false, ack: false };
  if (!sniff(bytes)) return { ...item, bytes: null, refused: REFUSED.UNSUPPORTED_IMAGE };
  const result = await redact(bytes);
  if (REFUSED[result.error]) return { ...item, bytes: null, refused: REFUSED[result.error] };
  try {
    if (!result.error) {
      item.base = await decode(result.png);
      if (item.base.width !== result.meta.width || item.base.height !== result.meta.height) throw new Error("BAD_RESPONSE");
      return { ...item, auto: true, korean: result.meta.korean, reduced: result.meta.reduced, boxes: result.meta.boxes };
    }
    item.base = await decode(bytes);
  } catch {
    return { ...item, base: null, bytes: null, refused: REFUSED.UNREADABLE_IMAGE };
  }
  if (item.base.width * item.base.height > MAX_PIXELS) {
    item.base.close();
    return { ...item, base: null, bytes: null, refused: REFUSED.TOO_MANY_PIXELS };
  }
  return { ...item, why: UNCHECKED[result.error] ?? "알 수 없는 문제가 생겼습니다." };
}

// ---- 내보내기 ----

async function bakeAll() {
  const out = [];
  for (const [index, item] of items.entries()) if (!item.refused) out.push([index, await bake(item)]);
  return out;
}

async function download(baked) {
  for (const [index, png] of baked) {
    const url = URL.createObjectURL(new Blob([png], { type: "image/png" }));
    urls.add(url);
    const link = document.createElement("a");
    link.href = url;
    link.download = `masked-${index + 1}.png`;
    link.click();
    setTimeout(() => { URL.revokeObjectURL(url); urls.delete(url); }, 5000);
    await new Promise((done) => setTimeout(done, 200));
  }
}

async function exporting(action) {
  if (busy) return;
  busy = true;
  buttons();
  try {
    await action(await bakeAll());
  } catch {
    status("가린 사진을 만들지 못했습니다. 첨부하지 않았습니다.", "bad");
  } finally {
    busy = false;
    buttons();
  }
}

const GONE = "원래 탭이 닫히거나 다른 곳으로 옮겨 첨부할 수 없습니다. [가린 사진 내려받기]로 저장해 직접 올리세요.";

$("download").addEventListener("click", () => exporting(async (baked) => {
  await download(baked);
  status("가린 사진을 내려받았습니다.", "ok");
}));

$("attach").addEventListener("click", () => exporting(async (baked) => {
  const attached = await new Promise((done) => {
    if (!tab) return done(false);
    const port = tab;
    port.onDisconnect.addListener(() => done(false));
    port.onMessage.addListener((m) => { if (typeof m.attached === "boolean") done(m.attached); });
    for (const [index, png] of baked) btpBytes.send(port, png, { index });
    port.postMessage({ attach: true });
  });
  if (attached) {
    release();
    window.close();
    return;
  }
  await download(baked);
  tab?.disconnect();
  tab = null;
  status(`첨부하지 못해 내려받았습니다. ${GONE}`, "bad");
}));

// 쥐고 있던 것을 모두 놓는다. 브라우저가 메모리를 실제로 언제 지우는지는 정할 수 없다.
function release() {
  for (const url of urls) URL.revokeObjectURL(url);
  urls.clear();
  for (const item of items) {
    item.base?.close();
    item.original?.close();
    item.bytes?.fill(0);
  }
  items = [];
  view.width = view.height = 1;
  tab?.disconnect();
  tab = null;
}

$("cancel").addEventListener("click", () => { release(); window.close(); });
addEventListener("pagehide", release);

// ---- 시작 ----

function collectFrom(port) {
  return new Promise((done) => {
    const found = [];
    const collect = btpBytes.collector();
    let total = null;
    port.onDisconnect.addListener(() => done(found));
    port.onMessage.addListener((message) => {
      if (Number.isInteger(message.total)) total = message.total;
      else if (message.error) found.push({ error: message.error });
      else if (typeof message.part === "string") {
        const bytes = collect(message);
        if (bytes) found.push({ bytes });
      }
      if (found.length === total) done(found);
    });
  });
}

(async () => {
  const id = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
  const claimed = await chrome.runtime.sendMessage({ kind: "claimJob", job: id }).catch(() => null);
  if (!claimed?.ok) return status("이 창은 더 쓸 수 없습니다. 사진을 다시 첨부하세요.", "bad");
  setTimeout(() => {
    release();
    busy = expired = true;
    $("tools").hidden = true;
    buttons();
    status("10분이 지나 사진을 지웠습니다. 다시 첨부하세요.", "bad");
  }, Math.max(0, claimed.job.createdAt + TTL - Date.now()));
  tab = chrome.tabs.connect(claimed.job.tabId, { frameId: claimed.job.frameId, name: `btp-image:${id}` });
  tab.onDisconnect.addListener(() => {
    tab = null;
    if (items.length) status(GONE, "bad");
    buttons();
  });
  const files = await collectFrom(tab);
  if (!files.length) return status("사진을 가져오지 못했습니다. 다시 첨부하세요.", "bad");
  for (const [n, file] of files.entries()) {
    status(`사진 ${n + 1} / ${files.length} 에서 개인정보를 찾는 중…`);
    const item = file.bytes ? await prepare(file.bytes) : { boxes: [], shown: [], refused: REFUSED[file.error] ?? REFUSED.UNREADABLE_IMAGE };
    if (expired) return item.base?.close();
    items.push(item);
  }
  busy = false;
  show();
  if (!tab) status(GONE, "bad");
})();
