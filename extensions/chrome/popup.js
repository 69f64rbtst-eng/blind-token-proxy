"use strict";
const ALIAS = /(tok_[a-z]+_[0-9a-f]{12})/;
const SHOW_SECONDS = 30;
const TEXT = {
  OK: "연결됨. 보내기 전에 개인정보를 토큰으로 바꿉니다.",
  NOT_PAIRED: "아직 연결되지 않았습니다. 전송을 막고 있습니다.",
  OFFLINE: "프록시에 연결할 수 없습니다. 전송을 막고 있습니다.",
  UNAUTHORIZED: "페어링 토큰이 맞지 않습니다. 전송을 막고 있습니다.",
  ORIGIN_NOT_ALLOWED: "프록시의 ALLOWED_EXT_ID 가 이 확장의 ID 와 다릅니다. 전송을 막고 있습니다.",
  PROXY_PAUSED: "프록시가 비상 정지 상태입니다. 전송을 막고 있습니다.",
};
const SERVER_ERRORS = {
  NOT_INSTALLED: "네이티브 호스트 미설치: btp native-host install 을 실행하세요",
  FORBIDDEN: "이 확장 ID 로 등록되지 않음: btp native-host install 을 다시 실행하세요",
  HOST_FAILED: "네이티브 호스트가 실행되지 않음: 저장소를 옮겼다면 다시 설치하세요",
  REPO_NOT_FOUND: "저장소를 찾지 못함: btp native-host install 을 다시 실행하세요",
  ENV_MISSING: "저장소에 .env 가 없습니다",
  CONFIG_ERROR: ".env 의 PROXY_PORT 를 확인하세요",
  PORT_IN_USE: "다른 프로그램(또는 옛 버전)이 포트를 쓰고 있습니다",
  START_FAILED: "켜지 못했습니다: 터미널에서 btp doctor 로 확인하세요",
  START_TIMEOUT: "아직 준비되지 않았습니다. 잠시 뒤 다시 여세요",
  STOP_FAILED: "끄지 못했습니다",
  PID_MISMATCH: "스위치로 켠 서버가 아니어서 끄지 않았습니다",
  NOT_MANAGED: "스위치로 켠 서버가 아니어서 끄지 않았습니다",
  BUSY: "다른 요청을 처리하는 중입니다",
};
const $ = (id) => document.getElementById(id);
const ask = (message) => chrome.runtime.sendMessage(message);
let passages = [];
let timer = 0;

function show(code) {
  $("status").textContent = TEXT[code] ?? `확인하지 못했습니다(${code}). 전송을 막고 있습니다.`;
  $("status").className = code === "OK" ? "ok" : "bad";
}

function render(values = {}) {
  $("passages").replaceChildren(...passages.map((text) => {
    const p = document.createElement("p");
    for (const part of text.split(ALIAS)) {
      if (Object.hasOwn(values, part)) {
        const mark = document.createElement("mark");
        mark.textContent = values[part];
        mark.title = part;
        p.append(mark);
      } else {
        p.append(part);
      }
    }
    return p;
  }));
}

function hide() {
  clearTimeout(timer);
  timer = 0;
  render();
  $("reveal").textContent = "원문 보기";
}

// 켜짐 / 꺼짐 / 네이티브 호스트 미설치 / 외부 실행 중(관리 불가)
function showServer(result) {
  const error = result.ok ? result.error : result.code;
  const external = result.running === true && !result.managed;
  const on = result.running === true || result.managed === true;
  $("power").checked = on;
  $("power").disabled = !result.ok || external || (error === "PORT_IN_USE" && !on);
  $("serverState").textContent = error && !external ? SERVER_ERRORS[error] ?? `확인하지 못했습니다(${error})`
    : external ? "외부 실행 중(관리 불가)"
    : result.running ? "켜짐"
    : result.managed ? "켜는 중이거나 답이 없음" : "꺼짐";
}

$("power").addEventListener("change", async (event) => {
  const cmd = event.target.checked ? "start" : "stop";
  event.target.disabled = true;
  $("serverState").textContent = cmd === "start" ? "켜는 중…" : "끄는 중… (보내던 결제가 있으면 기다립니다)";
  showServer(await ask({ kind: "server", cmd }));
  await load();
});

$("reveal").addEventListener("click", async () => {
  if (timer) return hide();
  const aliases = [...new Set(passages.flatMap((t) => t.split(ALIAS).filter((_, i) => i % 2)))];
  const result = await ask({ kind: "reveal", aliases });
  if (!result.ok) return show(result.code);
  render(result.values);
  $("reveal").textContent = `가리기(${SHOW_SECONDS}초 뒤 저절로)`;
  timer = setTimeout(hide, SHOW_SECONDS * 1000);
});

$("domRestore").addEventListener("change", (event) => ask({ kind: "setDomRestore", on: event.target.checked }));

$("pair").addEventListener("click", async () => {
  const result = await ask({ kind: "pair", port: Number($("port").value), token: $("token").value.trim() });
  $("token").value = "";
  show(result.code);
  if (result.ok) await load();
});

$("unpair").addEventListener("click", async () => {
  await ask({ kind: "unpair" });
  await load();
});

async function load() {
  const state = await ask({ kind: "state" });
  show(state.code);
  $("port").value = state.port ?? 8000;
  $("pairing").open = state.code !== "OK";
  $("dom").hidden = !state.paired;
  $("domRestore").checked = state.domRestore === true;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  try {
    passages = (await chrome.tabs.sendMessage(tab.id, { kind: "passages" }, { frameId: 0 })).passages;
  } catch {
    passages = []; // ChatGPT·Claude 가 아닌 탭
  }
  $("viewer").hidden = !passages.length;
  hide();
}

$("extId").textContent = chrome.runtime.id;
load();
ask({ kind: "server", cmd: "status" }).then(showServer);
