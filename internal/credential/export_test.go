package credential

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodeCredentialsJSONByteContract(t *testing.T) {
	credentials := []Entry{
		{ID: 1, User: "operator", Secret: "private-password", CredType: "password", SourceHost: "source", Notes: "line\n\"quoted\""},
		{ID: 2, User: "root", Secret: "private-key\nmaterial\n", CredType: "key", KeyFingerprint: "SHA256:fixture", SourceHost: "edge"},
	}
	want := "[\n  {\n    \"id\": 1,\n    \"user\": \"operator\",\n    \"type\": \"password\",\n    \"secret\": \"[REDACTED]\",\n    \"source_host\": \"source\",\n    \"notes\": \"line\\n\\\"quoted\\\"\"\n  },\n  {\n    \"id\": 2,\n    \"user\": \"root\",\n    \"type\": \"key\",\n    \"secret\": \"[SSH_KEY]\",\n    \"key_fingerprint\": \"SHA256:fixture\",\n    \"source_host\": \"edge\",\n    \"notes\": \"\"\n  }\n]\n"
	got, err := Encode(credentials, "json", false)
	if err != nil || string(got) != want {
		t.Fatalf("JSON byte contract: error=%v\ngot %q\nwant %q", err, got, want)
	}
	disclosed, err := Encode(credentials, "json", true)
	if err != nil {
		t.Fatal(err)
	}
	var records []Record
	if err := json.Unmarshal(disclosed, &records); err != nil {
		t.Fatal(err)
	}
	if records[0].Secret != credentials[0].Secret.Reveal() || records[1].Secret != credentials[1].Secret.Reveal() {
		t.Fatal("explicit JSON disclosure changed secret bytes")
	}
	expected := strings.Replace(want, "[REDACTED]", "private-password", 1)
	expected = strings.Replace(expected, "[SSH_KEY]", "private-key\\nmaterial\\n", 1)
	if string(disclosed) != expected {
		t.Fatalf("disclosed JSON byte contract: got %q want %q", disclosed, expected)
	}
}

func TestEncodeCredentialsEmptyAndUnsupported(t *testing.T) {
	got, err := Encode(nil, "json", false)
	if err != nil || string(got) != "[]\n" {
		t.Fatalf("empty json: output=%q error=%v", got, err)
	}
	got, err = Encode(nil, "xml", false)
	if err == nil || got != nil {
		t.Fatalf("unsupported format: output=%q error=%v", got, err)
	}
}
