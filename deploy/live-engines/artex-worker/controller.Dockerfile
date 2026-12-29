ARG ARTEX
FROM golang:1.26.11-bookworm@sha256:dc40a13b61304647ed7e5d581d246b86413dfc29d63c6d018310feb93cd98fc0 AS source
WORKDIR /src
ARG REVISION
ARG SOURCE_SHA256
RUN curl -fsSL "https://codeload.github.com/BaaRai/ARTEX/tar.gz/$REVISION" -o /tmp/source.tgz && \
    echo "$SOURCE_SHA256  /tmp/source.tgz" | sha256sum -c - && \
    tar -xzf /tmp/source.tgz --strip-components=1

# Preserve the pinned release UI as well as the API.
FROM node:22-bookworm-slim@sha256:e9f565d32859f0cbfb52125eafe8be39390f24dac302dc3cdf566e8ba3ab21ee AS web
ENV NEXT_TELEMETRY_DISABLED=1
WORKDIR /web
COPY --from=source /src/web/ ./
RUN npm ci --ignore-scripts && npm run build:static

FROM source AS build
RUN go mod vendor && go mod verify
COPY recorder.patch /tmp/
RUN git apply --unidiff-zero /tmp/recorder.patch
COPY --from=web /web/out ./server/webui/dist
ARG VERSION
RUN CGO_ENABLED=0 go build -mod=vendor -tags embedui -trimpath \
    -ldflags "-s -w -buildid= -X main.version=$VERSION -X main.revision=$REVISION" \
    -o /out/artex ./cmd/artex

FROM ${ARTEX}
COPY --from=build /out/artex /app/artex
