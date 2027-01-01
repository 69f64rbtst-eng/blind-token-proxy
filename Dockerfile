# 권장 실행(리눅스): 읽기 전용 루트, 권한 전부 제거
#   docker run --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
#     --network host --env-file ./btp-prod.env -v btp-data:/data blind-token-proxy:0.2.0
# 컨테이너 안에서도 127.0.0.1 에만 열리므로 -p 로는 닿지 않는다. 일부러 그렇게 두었다.
# 마스터 키는 이미지나 환경변수에 넣지 않는다(KEY_PROVIDER=vault_http).
FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY blind_token_proxy ./blind_token_proxy
RUN pip wheel --no-cache-dir --wheel-dir /wheels ".[slack]"

FROM python:3.13-slim
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels "blind-token-proxy[slack]" \
 && rm -rf /wheels \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin btp \
 && install -d -o btp -g btp -m 700 /data
ENV BTP_ENV=prod \
    KEY_PROVIDER=vault_http \
    PROXY_HOST=127.0.0.1 \
    PROXY_PORT=8000 \
    DB_PATH=/data/blind_token_proxy.db \
    PYTHONUTF8=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10001
WORKDIR /data
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["python", "-c", \
  "import os, urllib.request as u; u.build_opener(u.ProxyHandler({})).open('http://127.0.0.1:' + os.environ['PROXY_PORT'] + '/readyz', timeout=4)"]
CMD ["btp", "serve"]
