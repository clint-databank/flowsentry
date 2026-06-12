FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/flowsentryd ./cmd/flowsentryd

FROM gcr.io/distroless/static:nonroot
COPY --from=build /out/flowsentryd /flowsentryd
COPY migrations /migrations
USER nonroot:nonroot
EXPOSE 8080 9090 2055/udp 6343/udp
ENTRYPOINT ["/flowsentryd"]
