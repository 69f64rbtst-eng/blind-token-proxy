// 확장 안에서 주고받는 말은 JSON 이라 바이트를 그대로 실을 수 없다. 조각내어 글자로 바꿔 보낸다.
"use strict";
globalThis.btpBytes = {
  send(port, bytes, extra = {}) {
    const PART = 3 * 1024 * 1024; // 3의 배수라야 조각마다 따로 풀 수 있다
    for (let at = 0; at === 0 || at < bytes.length; at += PART) {
      let text = "";
      for (let i = at; i < Math.min(at + PART, bytes.length); i += 32768) {
        text += String.fromCharCode(...bytes.subarray(i, Math.min(i + 32768, at + PART)));
      }
      port.postMessage({ ...extra, part: btoa(text), last: at + PART >= bytes.length });
    }
  },
  // 조각을 모은다. 마지막 조각이면 이어 붙인 바이트를, 아니면 null 을 준다.
  collector(limit = 64 * 1024 * 1024) {
    let parts = [];
    let size = 0;
    return ({ part, last }) => {
      const bytes = Uint8Array.from(atob(part), (c) => c.charCodeAt(0));
      size += bytes.length;
      if (size > limit) throw new Error("TOO_LARGE");
      parts.push(bytes);
      if (!last) return null;
      const whole = new Uint8Array(size);
      let at = 0;
      for (const p of parts) { whole.set(p, at); at += p.length; }
      parts = [];
      size = 0;
      return whole;
    };
  },
};
