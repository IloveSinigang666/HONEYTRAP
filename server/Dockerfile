FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /bin/server ./cmd/server
RUN CGO_ENABLED=0 go build -o /bin/sensor ./cmd/sensor

FROM alpine:3.20
RUN adduser -D -u 10001 app
USER app
COPY --from=build /bin/server /bin/server
COPY --from=build /bin/sensor /bin/sensor
EXPOSE 8088 2222 8081 2121 3336
ENTRYPOINT ["/bin/server"]
