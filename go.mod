module github.com/norcms/agh-relay-agent

go 1.26.5

require (
	github.com/gorilla/websocket v1.5.3
	github.com/norcms/agh-relay-agent/proto v1.0.0
)

replace github.com/norcms/agh-relay-agent/proto => ./proto
