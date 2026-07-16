package proto_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/norcms/agh-relay-agent/proto"
)

func TestEnvelopeRoundTrip(t *testing.T) {
	want := proto.Hello{ProtoVersion: proto.ProtoVersion, PlatformID: "platform-1"}
	e, err := proto.NewEnvelope("request-1", proto.TypeHello, want)
	if err != nil {
		t.Fatal(err)
	}

	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}

	var decoded proto.Envelope
	err = json.Unmarshal(b, &decoded)
	if err != nil {
		t.Fatal(err)
	}

	var got proto.Hello
	err = proto.DecodeData(decoded, &got)
	if err != nil {
		t.Fatal(err)
	}

	if got != want || decoded.V != proto.ProtoVersion || decoded.Type != proto.TypeHello {
		t.Fatalf("unexpected round trip: envelope=%+v data=%+v", decoded, got)
	}
}

func TestErrorEnvelope(t *testing.T) {
	e := proto.NewError("request-2", proto.TypeHelloAck, errors.New("version mismatch"))
	if e.Err != "version mismatch" || e.ID != "request-2" || e.V != proto.ProtoVersion {
		t.Fatalf("unexpected error envelope: %+v", e)
	}
}

func TestMessageTypesUnique(t *testing.T) {
	types := []string{
		proto.TypeHello,
		proto.TypeHelloAck,
		proto.TypePing,
		proto.TypePong,
		proto.TypeConfigApply,
		proto.TypeConfigAck,
		proto.TypeTokenRotate,
		proto.TypeTokenRotateAck,
		proto.TypeTokenCommit,
		proto.TypeTokenRollback,
		proto.TypeStatsPush,
		proto.TypeSelfcheckRun,
		proto.TypeSelfcheckResult,
		proto.TypeLogTail,
		proto.TypeLogEntry,
	}

	seen := map[string]bool{}
	for _, messageType := range types {
		if messageType == "" || seen[messageType] {
			t.Fatalf("empty or duplicate message type %q", messageType)
		}

		seen[messageType] = true
	}
}
