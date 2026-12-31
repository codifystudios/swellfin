# swellfin without the web app: server, worker and CLI.
FROM golang:1.27.5-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY db ./db
COPY internal ./internal
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/swellfin-server ./cmd/server \
 && go build -trimpath -ldflags="-s -w" -o /out/swellfin-worker ./cmd/worker \
 && go build -trimpath -ldflags="-s -w" -o /out/swellfin ./cmd/cli \
 && mkdir -p /out/etc/keys /out/etc/tls && chmod 700 /out/etc/keys /out/etc/tls

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=build /out/swellfin-server /out/swellfin-worker /out/swellfin /usr/local/bin/
# A volume mounted here starts with these directories and their owner.
COPY --from=build --chown=65532:65532 /out/etc /etc/swellfin

ENV SWELLFIN_DASHBOARD=false
USER 65532:65532
CMD ["swellfin-server"]
