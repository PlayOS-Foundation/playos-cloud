# PlayOSUniverse account service (Sprint 25)
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/accountd ./cmd/accountd

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /out/accountd /usr/local/bin/accountd
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/accountd"]
