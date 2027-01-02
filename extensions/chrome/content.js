// 보내는 순간을 붙잡아, 프록시가 토큰으로 바꿔 준 글만 나가게 한다.
// 페이지의 스크립트와 나뉜 공간(isolated world)에서 돈다. 페어링 토큰은 여기에 오지 않는다.
"use strict";
(() => {
  const ALIAS = /tok_[a-z]+_[0-9a-f]{12}/g;
  const MAIN = ["#prompt-textarea", "[data-testid='chat-input']", "div.ProseMirror[contenteditable='true']"];
  const EDITABLE = "textarea, [contenteditable='true'], [contenteditable='plaintext-only']";
  const SEND = /send|submit|보내기|전송|제출/i;
  const NOT_SEND = /stop|cancel|feedback|share|중지|취소|피드백|공유/i;
  const SEND_TEXT = /^(send|save|submit|보내기|전송|저장|제출|save & submit|저장 및 제출)$/i;
  const BLOCK = /^(P|DIV|LI|UL|OL|PRE|BLOCKQUOTE|H[1-6]|TABLE|TR)$/;
  const WHY = {
    NOT_PAIRED: "확장이 프록시와 아직 연결되지 않았습니다. 확장 아이콘을 눌러 연결하세요.",
    OFFLINE: "내 컴퓨터의 blind-token-proxy 에 연결할 수 없습니다. btp serve 가 켜져 있는지 확인하세요.",
    UNAUTHORIZED: "페어링 토큰이 맞지 않습니다. 확장 아이콘을 눌러 다시 연결하세요.",
    ORIGIN_NOT_ALLOWED: "프록시의 ALLOWED_EXT_ID 가 이 확장의 ID 와 다릅니다.",
    PROXY_PAUSED: "프록시가 비상 정지 상태입니다.",
    UNSUPPORTED_VALUE: "토큰으로 바꿀 수 없는 모양의 개인정보가 있습니다. 그 부분을 지우고 보내세요.",
    EXCEPTION_NOT_ALLOWED: "그대로 보낼 수 없는 번호입니다.",
    TOO_MANY_ITEMS: "한 번에 바꿀 수 있는 개수를 넘었습니다. 나눠서 보내세요.",
    TOO_LARGE: "글이 너무 깁니다. 나눠서 보내세요.",
    TOO_MANY_BROWSER_TOKENS: "보관 중인 토큰이 너무 많습니다. 오래된 토큰을 폐기하세요.",
    RELOAD: "확장이 바뀌었습니다. 페이지를 새로고침하세요.",
  };
  const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
  let busy = false;
  let verified = { text: null, until: 0 }; // 방금 확인을 마친 글. 글자가 하나라도 달라지면 쓸 수 없다
  let domRestore = false;
  let held = null; // 애매한 번호가 있어 사람의 선택을 기다리는 글

  async function ask(message) {
    try {
      return (await chrome.runtime.sendMessage(message)) ?? { ok: false, code: "OFFLINE" };
    } catch {
      return { ok: false, code: "RELOAD" };
    }
  }

  // ---- 입력창 ----

  const visible = (el) => el.getClientRects().length > 0;

  function mainEditor() {
    for (const selector of MAIN) {
      const found = [...document.querySelectorAll(selector)].find(visible);
      if (found) return found;
    }
    return null;
  }

  function editorOf(target) {
    const inner = target instanceof Element ? target : target?.parentElement;
    let editor = inner?.closest(EDITABLE) ?? null;
    while (editor?.parentElement?.closest(EDITABLE)) editor = editor.parentElement.closest(EDITABLE);
    return editor;
  }

  function read(editor) {
    if (editor instanceof HTMLTextAreaElement) return { text: editor.value, nodes: null };
    const nodes = [];
    let text = "";
    const line = () => { if (text && !text.endsWith("\n")) text += "\n"; };
    (function walk(parent) {
      for (const child of parent.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) {
          nodes.push({ node: child, start: text.length });
          text += child.data;
        } else if (child.nodeName === "BR") {
          text += "\n";
        } else if (child.nodeType === Node.ELEMENT_NODE) {
          const block = BLOCK.test(child.nodeName);
          if (block) line();
          walk(child);
          if (block) line();
        }
      }
    })(editor);
    return { text, nodes };
  }

  function select(editor, start, end) {
    if (editor instanceof HTMLTextAreaElement) {
      editor.setSelectionRange(start, end);
      return true;
    }
    const { nodes } = read(editor);
    const from = nodes.find((n) => n.start <= start && start < n.start + n.node.length);
    const to = nodes.find((n) => n.start < end && end <= n.start + n.node.length);
    if (!from || !to) return false;
    const range = document.createRange();
    range.setStart(from.node, start - from.start);
    range.setEnd(to.node, end - to.start);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    return true;
  }

  // 바뀔 자리만 골라 타자를 친 것처럼 바꾼다. 줄바꿈과 서식이 그대로 남는다. 뒤에서부터 바꿔 앞 위치를 지킨다.
  async function replaceAll(editor, replacements) {
    editor.focus();
    for (const { start, end, alias } of [...replacements].reverse()) {
      if (!select(editor, start, end)) return;
      await sleep(20); // 편집기가 선택 위치를 따라올 시간
      document.execCommand("insertText", false, alias);
      await sleep(20);
    }
  }

  // ---- 보내기 단추 ----

  function sendLike(button) {
    const label = [button.dataset.testid, button.id, button.getAttribute("aria-label")].join(" ");
    const text = button.textContent.trim();
    if (NOT_SEND.test(label) || NOT_SEND.test(text)) return false;
    return SEND.test(label) || SEND_TEXT.test(text) || (button.type === "submit" && Boolean(button.form?.querySelector(EDITABLE)));
  }

  function nearby(start, pick) {
    for (let at = start.parentElement; at; at = at.parentElement) {
      const found = pick(at);
      if (found) return found;
    }
    return null;
  }

  const sendButton = (editor) => nearby(editor, (box) =>
    [...box.querySelectorAll("button, input[type='submit']")].filter((b) => visible(b) && !b.disabled && sendLike(b)).at(-1));
  const editorNear = (button) => nearby(button, (box) => [...box.querySelectorAll(EDITABLE)].find(visible));

  // ---- 보호 전송 ----

  const isVerified = (editor) => Date.now() < verified.until && read(editor).text === verified.text;

  async function protectAndSend(editor) {
    if (busy) return;
    busy = true;
    try {
      unrestorePage();
      const before = read(editor).text;
      const maskAll = held === before; // 물어본 글을 그대로 다시 보내면 가리고 보낸다
      closeQuestion();
      await sameConversation();
      say("확인하는 중…");
      const result = await ask({ kind: "protect", text: before });
      if (!result.ok) return say(`보내지 않았습니다. ${WHY[result.code] ?? "개인정보를 확인하지 못했습니다."}`, true);
      if (read(editor).text !== before) return say("확인하는 사이 글이 바뀌어 보내지 않았습니다. 다시 보내세요.", true);
      if (result.gray.length && !maskAll) return askAboutGray(editor, before, result.gray);
      if (result.replacements.length) await replaceAll(editor, result.replacements);
      const after = read(editor).text;
      if (after.trim() !== result.text.trim() || stillRestored(after)) {
        return say("입력창의 개인정보를 토큰으로 바꾸지 못해 보내지 않았습니다. 직접 지우고 보내세요.", true);
      }
      let button = null;
      for (let i = 0; i < 20 && !(button = sendButton(editor)); i++) await sleep(50);
      if (!button) return say("보내기 단추를 찾지 못해 보내지 않았습니다.", true);
      if (read(editor).text !== after) return say("확인하는 사이 글이 바뀌어 보내지 않았습니다. 다시 보내세요.", true);
      verified = { text: after, until: Date.now() + 1500 };
      button.click();
      lastSent = Date.now();
      say(result.replacements.length ? `개인정보 ${result.replacements.length}곳을 토큰으로 바꿔 보냈습니다.` : "찾은 개인정보가 없어 그대로 보냈습니다.");
    } finally {
      busy = false;
    }
  }

  function stop(event) {
    event.preventDefault();
    event.stopImmediatePropagation();
  }

  function guard(event, editor) {
    if (!editor || isVerified(editor)) return;
    stop(event);
    protectAndSend(editor);
  }

  // document_start 에 window 의 capture 단계로 걸어, 페이지의 처리기보다 먼저 받는다.
  addEventListener("keydown", (event) => {
    if (event.key !== "Enter" || event.isComposing || event.keyCode === 229 || event.shiftKey || event.altKey) return;
    const editor = editorOf(event.composedPath()[0]);
    if (!editor) return;
    if (editor === mainEditor() || event.ctrlKey || event.metaKey) return guard(event, editor);
    // 보낸 글 고치기처럼 다른 입력창에서는 Enter 가 줄바꿈인지 전송인지 알 수 없다. 늘 줄바꿈으로 만든다.
    stop(event);
    document.execCommand("insertLineBreak");
  }, true);

  addEventListener("click", (event) => {
    const button = event.composedPath().find((el) => el instanceof Element && el.matches("button, [role='button'], input[type='submit']"));
    if (button && sendLike(button)) guard(event, editorNear(button));
  }, true);

  addEventListener("submit", (event) => {
    if (event.target instanceof Element) guard(event, [...event.target.querySelectorAll(EDITABLE)].find(visible));
  }, true);

  // ---- 사진: 첨부를 붙잡아 확인 창에서 가린 것만 돌려받는다 ----

  const IMAGE_NAME = /\.(png|jpe?g|jfif|webp|gif|bmp|heic|heif|avif|tiff?|svg|ico)$/i;
  const DOCUMENT_WARNING = "현재 v0.4.0은 이미지만 검사합니다. 문서는 자동 보호되지 않습니다.";
  const MAX_FILES = 10;
  const MAX_FILE = 30 * 1024 * 1024;
  const JOB_TTL = 10 * 60 * 1000;
  const passed = new WeakSet(); // 우리가 다시 일으킨 사건. 이것만 그대로 지나간다
  const jobs = new Map(); // job_id → { files, kind, target, path }

  const isImage = (file) => file.type.startsWith("image/") || IMAGE_NAME.test(file.name);

  // 붙잡았으면 true. 사진이 하나라도 있으면 함께 고른 문서까지 모두 붙잡아 두었다가 같은 순서로 첨부한다.
  function takeImages(event, list, kind, target) {
    const files = [...(list ?? [])];
    if (!files.length) return false;
    const images = files.filter(isImage).length;
    if (images < files.length) say(DOCUMENT_WARNING, true);
    if (!images) return false;
    stop(event);
    if (files.length > MAX_FILES) {
      say(`한 번에 ${MAX_FILES}개까지만 첨부할 수 있습니다. 나눠서 올리세요.`, true);
      return true;
    }
    const job = crypto.randomUUID();
    jobs.set(job, { files, kind, target, path: location.pathname });
    setTimeout(() => jobs.delete(job), JOB_TTL);
    ask({ kind: "openImages", job }).then((result) => {
      if (result.ok) return images < files.length || say(`사진 ${images}장을 확인 창에서 가린 뒤 첨부하세요.`);
      jobs.delete(job);
      say(`사진을 첨부하지 않았습니다. ${WHY[result.code] ?? "확인 창을 열지 못했습니다."}`, true);
    });
    return true;
  }

  const fileInput = (event) => {
    const input = event.composedPath()[0];
    return !passed.has(event) && input instanceof HTMLInputElement && input.type === "file" ? input : null;
  };

  // 파일을 고르면 input 이 먼저, change 가 다음에 온다. 둘 다 막고 change 에서 한 번만 다룬다.
  addEventListener("input", (event) => {
    if (fileInput(event) && [...event.composedPath()[0].files].some(isImage)) event.stopImmediatePropagation();
  }, true);

  addEventListener("change", (event) => {
    const input = fileInput(event);
    if (input && takeImages(event, input.files, "change", input)) input.value = "";
  }, true);

  addEventListener("paste", (event) => {
    if (passed.has(event)) return;
    const target = event.composedPath()[0];
    const text = event.clipboardData?.getData("text/plain");
    if (!takeImages(event, event.clipboardData?.files, "paste", target) || !text) return;
    // 글과 사진이 함께 왔다. 글은 입력창에 넣어 두면 보낼 때 늘 하던 대로 토큰으로 바뀐다.
    const editor = editorOf(target) ?? mainEditor();
    if (!editor) return;
    if (editorOf(target) !== editor) editor.focus();
    document.execCommand("insertText", false, text);
  }, true);

  addEventListener("drop", (event) => {
    if (passed.has(event)) return;
    const target = event.composedPath()[0];
    if (takeImages(event, event.dataTransfer?.files, "drop", target)) {
      target.dispatchEvent(new DragEvent("dragleave", { bubbles: true })); // 페이지가 띄운 '여기에 놓으세요' 화면을 거두게 한다
    }
  }, true);

  function attach({ kind, target, path }, files) {
    if (location.pathname !== path) return false;
    const data = new DataTransfer();
    for (const file of files) data.items.add(file);
    const again = (at, event) => {
      passed.add(event);
      return !at.dispatchEvent(event); // 페이지가 받아 처리했으면 기본 동작을 막는다
    };
    const at = target.isConnected ? target : mainEditor();
    const init = { bubbles: true, cancelable: true, composed: true };
    if (kind === "paste" && at && again(at, new ClipboardEvent("paste", { ...init, clipboardData: data }))) return true;
    if (kind === "drop" && at && again(at, new DragEvent("drop", { ...init, dataTransfer: data }))) return true;
    const input = kind === "change" && target.isConnected ? target
      : [...document.querySelectorAll("input[type='file']")].find((i) => !i.accept || /image|png/i.test(i.accept));
    if (!input || input.disabled || (files.length > 1 && !input.multiple)) return false;
    input.files = data.files;
    again(input, new Event("input", init));
    again(input, new Event("change", init));
    return true;
  }

  // 확인 창이 이 탭에 직접 이어 사진을 가져가고, 가린 사진을 돌려준다.
  chrome.runtime.onConnect.addListener((port) => {
    const id = port.name.replace(/^btp-image:/, "");
    const job = jobs.get(id);
    const fromUs = port.sender?.id === chrome.runtime.id && port.sender.url?.split("#")[0] === chrome.runtime.getURL("image_redact.html");
    if (!fromUs || !job) return port.disconnect();
    jobs.delete(id); // 한 번만 내준다
    const images = job.files.filter(isImage);
    port.postMessage({ total: images.length });
    (async () => {
      for (const file of images) {
        try {
          if (file.size > MAX_FILE) throw new Error("TOO_LARGE");
          btpBytes.send(port, new Uint8Array(await file.arrayBuffer()));
        } catch (e) {
          port.postMessage({ error: e.message === "TOO_LARGE" ? "TOO_LARGE" : "UNREADABLE_IMAGE" });
        }
      }
      // 여기서는 사진을 더 쥐고 있지 않는다. 문서는 첨부할 때까지 둔다.
      images.length = 0;
      job.files = job.files.map((file) => isImage(file) ? null : file);
    })().catch(() => {}); // 보내는 사이 창이 닫혔다
    const collect = btpBytes.collector();
    const masked = new Map();
    port.onMessage.addListener((message) => {
      if (!message.attach) {
        const bytes = collect(message);
        if (bytes) masked.set(message.index, new File([bytes], `masked-${message.index + 1}.png`, { type: "image/png" }));
        return;
      }
      let index = 0;
      const files = job.files.map((file) => file ?? masked.get(index++)).filter(Boolean);
      const attached = masked.size > 0 && attach(job, files);
      masked.clear();
      if (attached) say("가린 사진을 첨부했습니다.");
      port.postMessage({ attached });
    });
    port.onDisconnect.addListener(() => { job.files = []; masked.clear(); });
  });

  // ---- 애매한 번호: 이 값이 든 글에서만 한 번 묻는다 ----

  let question = null;

  function closeQuestion() {
    held = null;
    question?.replaceChildren();
    if (question) question.style.display = "none";
  }

  // 값은 이미 입력창에 있는 것이고, 닫힌 shadow DOM 이라 페이지가 이 상자를 읽거나 누를 수 없다.
  function askAboutGray(editor, text, values) {
    if (!question) return say("보내지 않았습니다. 페이지를 새로고침하세요.", true);
    held = text;
    const again = () => { if (editor.isConnected) protectAndSend(editor); else closeQuestion(); };
    const line = document.createElement("div");
    line.textContent = "사업자번호·주문번호일 수도, 계좌번호일 수도 있는 번호가 있습니다. 아직 보내지 않았습니다.";
    const choice = (label, main, action) => {
      const button = document.createElement("button");
      button.textContent = label;
      button.style.cssText = `display:block;width:100%;margin-top:6px;padding:8px 10px;border-radius:6px;font:inherit;cursor:pointer;border:1px solid #0b5cd6;background:${main ? "#0b5cd6" : "#fff"};color:${main ? "#fff" : "#0b5cd6"}`;
      button.addEventListener("click", (event) => { if (event.isTrusted && !busy) action(); });
      return button;
    };
    question.replaceChildren(line, choice("가리고 보내기", true, again), ...values.map((value) =>
      choice(`이번 대화에서 ${value} 만 그대로 보내기`, false, async () => {
        const result = await ask({ kind: "allowGray", value });
        if (!result.ok) return say("예외로 둘 수 없습니다. 가리고 보내거나 지우세요.", true);
        held = null;
        again();
      })));
    question.style.display = "block";
    notice.style.display = "none";
  }

  // 같은 탭에서 다른 대화로 옮기면 예외를 지운다. 새 대화의 첫 글을 보내 주소가 생긴 것은 같은 대화다.
  let conversation = location.pathname;
  let lastSent = 0;

  async function sameConversation() {
    if (location.pathname === conversation) return;
    const justStarted = !/[0-9a-f]{8}-/.test(conversation) && Date.now() - lastSent < 60000;
    conversation = location.pathname;
    lastSent = 0;
    if (justStarted) return;
    closeQuestion();
    await ask({ kind: "forgetGray" });
  }

  ask({ kind: "forgetGray" }); // 새로 연 문서는 예외 없이 시작한다
  addEventListener("pageshow", (event) => { if (event.persisted) ask({ kind: "forgetGray" }); });

  // ---- 안내줄과 [PII 보호 전송] 단추. 원문은 넣지 않는다 ----

  let notice = null;
  let noticeTimer = 0;

  function say(text, warn = false) {
    if (!notice) return;
    notice.textContent = text;
    notice.style.cssText = `display:block;max-width:300px;margin:0 0 6px auto;padding:8px 12px;border-radius:8px;color:#fff;background:${warn ? "#c62828" : "#37474f"}`;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { notice.style.display = "none"; }, warn ? 15000 : 3000);
  }

  function addPanel() {
    const host = document.createElement("div");
    host.style.cssText = "all:initial;position:fixed;right:12px;bottom:84px;z-index:2147483647;font:13px/1.5 system-ui,sans-serif";
    const root = host.attachShadow({ mode: "closed" });
    notice = document.createElement("div");
    notice.style.display = "none";
    notice.setAttribute("role", "status");
    question = document.createElement("div");
    question.style.cssText = "display:none;max-width:340px;margin:0 0 6px auto;padding:10px 12px;border:1px solid #b26a00;border-radius:8px;background:#fff;color:#1b1f24";
    question.setAttribute("role", "alertdialog");
    const button = document.createElement("button");
    button.textContent = "PII 보호 전송";
    button.style.cssText = "display:block;margin-left:auto;padding:8px 12px;border:0;border-radius:8px;background:#0b5cd6;color:#fff;font:inherit;cursor:pointer";
    button.addEventListener("click", () => {
      const editor = mainEditor();
      if (editor && read(editor).text.trim()) protectAndSend(editor);
      else say(editor ? "보낼 글이 없습니다." : "입력창을 찾지 못했습니다.", !editor);
    });
    root.append(notice, question, button);
    document.documentElement.append(host);
  }

  // ---- 선택 기능: 답변 글자를 페이지 안에서 원문으로 바꾸기(기본은 꺼짐) ----

  const restored = new Map(); // 글자 노드 → { original, shown, values }
  const unknown = new Set();
  let pauseRestoreUntil = 0;

  function tokenNodes() {
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => n.data.match(ALIAS) && !n.parentElement?.closest(`${EDITABLE}, script, style`)
        ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT,
    });
    const out = [];
    while (walker.nextNode()) out.push(walker.currentNode);
    return out;
  }

  async function restorePage() {
    if (!domRestore || busy || Date.now() < pauseRestoreUntil) return;
    const nodes = tokenNodes();
    const aliases = [...new Set(nodes.flatMap((n) => n.data.match(ALIAS)))].filter((a) => !unknown.has(a)).slice(0, 50);
    if (!aliases.length) return;
    const result = await ask({ kind: "restoreInPage", aliases });
    if (!result.ok || !domRestore || busy || Date.now() < pauseRestoreUntil) return;
    for (const a of aliases) if (!Object.hasOwn(result.values, a)) unknown.add(a);
    for (const node of nodes) {
      const original = node.data;
      const values = [];
      const shown = original.replace(ALIAS, (a) => {
        if (!Object.hasOwn(result.values, a)) return a;
        values.push(result.values[a]);
        return result.values[a];
      });
      if (!values.length || !node.isConnected) continue;
      node.data = shown;
      node.parentElement.setAttribute("data-btp-restored", "");
      restored.set(node, { original, shown, values });
    }
  }

  // 보내기 전에는 페이지 글자를 모두 토큰으로 되돌린다.
  function unrestorePage() {
    pauseRestoreUntil = Date.now() + 4000;
    for (const [node, { original, shown }] of restored) {
      if (node.data === shown) node.data = original;
      node.parentElement?.removeAttribute("data-btp-restored");
    }
  }

  // 되돌려 보여 준 원문이 입력창에 그대로 남았는지 다시 본다(복사해 붙인 경우).
  function stillRestored(text) {
    const flat = (s) => s.normalize("NFKC").replace(/[\s\-.()/]/g, "").toLowerCase();
    const whole = flat(text);
    return [...restored.values()].some(({ values }) => values.some((v) => whole.includes(flat(v))));
  }

  // ---- 팝업이 답변을 보여 줄 때: 토큰이 든 문단만 준다. 원문은 여기에 없다 ----

  function passages() {
    unrestorePage();
    const blocks = new Set(tokenNodes().map((n) => n.parentElement.closest("p, li, pre, td, h1, h2, h3, h4, blockquote, div")));
    return [...new Set([...blocks].filter(Boolean).map((b) => b.textContent.trim().slice(0, 2000)).filter(Boolean))].slice(-20);
  }

  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (sender.id === chrome.runtime.id && message?.kind === "passages") reply({ passages: passages() });
    return false;
  });

  // ---- 상태 ----

  async function report() {
    await sameConversation();
    const result = await ask({ kind: "status", editor: Boolean(mainEditor()) });
    domRestore = result.ok && result.domRestore === true;
    if (!domRestore && restored.size) {
      unrestorePage();
      restored.clear();
    }
    if (!result.ok || result.code !== "OK") {
      say(`보호할 수 없어 전송을 막습니다. ${WHY[result.ok ? result.code : "RELOAD"] ?? ""}`, true);
    }
    restorePage();
  }

  function start() {
    addPanel();
    report();
    setInterval(() => { if (!document.hidden) report(); }, 15000);
    let timer = 0;
    let editorSeen = Boolean(mainEditor());
    new MutationObserver(() => {
      if (timer) return;
      timer = setTimeout(() => {
        timer = 0;
        sameConversation();
        if (Boolean(mainEditor()) !== editorSeen) {
          editorSeen = !editorSeen;
          report();
        } else {
          restorePage();
        }
      }, 500);
    }).observe(document.body, { childList: true, subtree: true, characterData: true });
  }

  if (document.readyState === "loading") addEventListener("DOMContentLoaded", start, { once: true });
  else start();
})();
