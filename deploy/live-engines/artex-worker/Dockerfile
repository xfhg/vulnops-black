# Build once at host installation. The controller and the task worker are both digest-pinned.
ARG ARTEX
ARG WORKER
FROM ${ARTEX} AS tools
COPY requirements.txt /tmp/worker-requirements.txt
RUN python -m pip install --no-cache-dir --disable-pip-version-check --only-binary=:all: \
    --python-version 3.11 --require-hashes --no-deps --target /out/opt/python -r /tmp/worker-requirements.txt

# Use the matching Chromium builds already in ARTEX. Copy their runtime libraries,
# not the controller, its privileged entrypoint, volumes or other tools.
COPY chromium /tmp/chromium
RUN set -eu; \
    mkdir -p /out/opt/browsers /out/opt/chrome-libs /out/usr/local/bin; \
    rev=$(node -p "require('/out/opt/python/playwright/driver/package/browsers.json').browsers.find(b=>b.name==='chromium').revision"); \
    for name in chromium chromium_headless_shell; do \
        cp -a "/root/.cache/ms-playwright/$name-$rev" /out/opt/browsers/; \
    done; \
    for bin in /out/opt/browsers/*/chrome-linux64/chrome /out/opt/browsers/*/chrome-headless-shell-linux64/chrome-headless-shell; do \
        ldd "$bin" | awk '$2 == "=>" {print $3}' | xargs -r cp -L -t /out/opt/chrome-libs; \
        mv "$bin" "$bin.real"; install -m 755 /tmp/chromium "$bin"; \
    done; \
    ln -s "/opt/browsers/chromium-$rev/chrome-linux64/chrome" /out/usr/local/bin/chromium; \
    ln -s /opt/python/playwright/driver/node /out/usr/local/bin/node; \
    mkdir /out/opt/node; ln -s /opt/python/playwright/driver/package /out/opt/node/playwright

FROM ${WORKER}
USER root
COPY --from=tools /out/ /
COPY --from=tools /usr/share/fonts/truetype/ /usr/share/fonts/truetype/
COPY --from=tools /etc/fonts/ /etc/fonts/
COPY sitecustomize.py /opt/python/
ENV PYTHONPATH=/opt/python NODE_PATH=/opt/node PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
# The controller stages this public certificate in the task mount before dispatch.
RUN mkdir -p /app/data/traffic/_ca && ln -s /workspace/.artex-recorder.crt /app/data/traffic/_ca/mitmproxy-ca-cert.pem
ENV SSL_CERT_FILE=/workspace/.artex-recorder.crt REQUESTS_CA_BUNDLE=/workspace/.artex-recorder.crt \
    CURL_CA_BUNDLE=/workspace/.artex-recorder.crt NODE_EXTRA_CA_CERTS=/workspace/.artex-recorder.crt
RUN ln -s /usr/bin/python3 /usr/local/bin/python && python -B -c "import requests, playwright.sync_api, websocket" \
    && node -e "require('playwright').chromium.executablePath()"
USER 10001:10001
