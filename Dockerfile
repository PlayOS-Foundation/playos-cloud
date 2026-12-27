# PlayOSUniverse account service (Sprint 25)
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/accountd ./cmd/accountd

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && addgroup -S -g 65532 playos && adduser -S -D -H -u 65532 -G playos playos
COPY --from=build /out/accountd /usr/local/bin/accountd
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/accountd"]
