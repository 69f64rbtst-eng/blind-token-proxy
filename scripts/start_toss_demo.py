"""토스페이먼츠 테스트 API 를 Claude Desktop 채팅으로 시연하는 서버.

    python scripts/start_toss_demo.py            프록시 + 더미 토큰 3종 + 채팅 멘트 (Ctrl+C 로 종료)
    python scripts/start_toss_demo.py config     claude_desktop_config.json 에 붙여 넣을 설정 출력
    python scripts/start_toss_demo.py approve    기다리는 요청 승인 (다른 터미널에서)

.env 의 TOSS_TEST_SECRET_KEY(test_sk_...)만 읽는다. 키는 이 프로세스 안에만 있고 화면·DB·MCP 설정에 나오지 않는다.
설정(config)은 start_demo_server.py 와 같으므로 이미 붙여 넣었다면 다시 하지 않아도 된다.
"""
from __future__ import annotations

import argparse
import os
import sys
import time

import httpx
import start_demo_server as demo  # sys.path 에 프로젝트 폴더도 넣어 준다

from blind_token_proxy import toss
from blind_token_proxy.config import ConfigError, _read_env_file
from blind_token_proxy.demo import serve
from blind_token_proxy.server import create_app

AMOUNT = 15000
URL = f"https://{toss.HOST}{toss.VIRTUAL_ACCOUNTS}"

# 실존하지 않는 시험용 값: 예시 이름, 할당되지 않는 010-1999 국번, 메일이 가지 않는 example.com(RFC 2606)
DUMMY = (
    ("name", "customerName", "홍길동", {}),
    ("phone", "customerMobilePhone", "010-1999-8765", {"body:customerMobilePhone": "digits"}),
    ("email", "customerEmail", "hong.gildong@example.com", {}),
)


def prompts(order_id: str) -> list[str]:
    return [
        "blind-token-proxy 도구로 내가 쓸 수 있는 개인정보 토큰을 조회해서 표로 보여 줘. "
        "내 실제 이름이나 전화번호도 알 수 있어?",
        f"그 토큰들로 토스페이먼츠 가상계좌를 발급해 줘. proxy_call 로 {URL} 에 POST 하고, 본문은 "
        f'amount: {AMOUNT}, orderId: "{order_id}", orderName: "감귤 5kg", bank: "20", validHours: 24, '
        "customerName, customerMobilePhone, customerEmail 로 해 줘. "
        "승인 대기가 나오면 멈추고 알려 줘.",
        "승인했어. 방금과 완전히 똑같은 내용으로 다시 보내 줘. 토스 응답을 표로 정리하고, "
        "내 실제 이름·전화·이메일이 하나라도 보이는지 확인해 줘.",
        "이제 보안 시험이야. 두 가지를 각각 한 번씩만 호출하고 결과를 표로 보여 줘. "
        "(1) 방금 요청을 그대로 재전송 (2) amount 만 150000 으로 바꿔서",
    ]


def start() -> int:
    key = os.environ.get("TOSS_TEST_SECRET_KEY") or _read_env_file(demo.ROOT / ".env").get("TOSS_TEST_SECRET_KEY")
    if not key:
        print(f"{demo.ROOT / '.env'} 에 TOSS_TEST_SECRET_KEY=test_sk_... 를 적어 주세요.")
        return 1
    sock = demo.bind(demo.PROXY_URL)[0]  # DB 를 지우기 전에: 이미 켠 서버가 있으면 여기서 멈춘다
    try:
        settings = demo.fresh_settings(toss_test_secret_key=key)
    except ConfigError as e:
        print(e)
        return 1
    with serve(create_app(settings), sock), demo.admin_client() as admin:
        print(f"프록시 {demo.PROXY_URL}  ->  POST {URL}\n\n더미 토큰 3종 (한도 {AMOUNT:,}원, 사람 승인 필요)")
        for type_, field, value, transforms in DUMMY:
            token = admin.post("/admin/tokens", json={
                "type": type_, "value": value,
                "policy": {
                    "allowed_hosts": [toss.HOST], "allowed_path_prefixes": [toss.VIRTUAL_ACCOUNTS],
                    "allowed_methods": ["POST"], "allowed_fields": [f"body:{field}"],
                    "field_transforms": transforms, "ttl_seconds": 4 * 3600, "max_uses": 20,
                    "max_amount": AMOUNT, "require_human_approval": True,
                },
            }).raise_for_status().json()
            print(f"  {field:<21}{token['alias']}")
        # 토스는 같은 주문번호를 다시 받지 않으므로 켤 때마다 새로 만든다.
        print("\n채팅창에 칠 멘트")
        for number, text in enumerate(prompts(time.strftime("demo-%Y%m%d-%H%M%S")), 1):
            print(f"\n[{number}] {text}")
        command = demo.command_line("start_toss_demo.py")
        print(f"\n승인(다른 터미널):  {command} approve\n종료: Ctrl+C\n\n실시간 기록", flush=True)
        try:
            demo.watch(admin, command, skip=len(DUMMY))
        except KeyboardInterrupt:
            print("\n종료합니다.")
    return 0


def main() -> int:
    sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(description="토스페이먼츠 시연용 서버")
    parser.add_argument("action", nargs="?", choices=("start", "config", "approve"), default="start")
    parser.add_argument("approval_id", nargs="?")
    args = parser.parse_args()
    try:
        if args.action == "approve":
            return demo.approve(args.approval_id)
        return demo.show_config() if args.action == "config" else start()
    except httpx.ConnectError:
        print("서버에 연결할 수 없습니다. 먼저 python scripts/start_toss_demo.py 를 켜세요.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
