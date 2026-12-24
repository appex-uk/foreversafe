package strictjson

import "testing"

func TestUnmarshal(t *testing.T) {
	t.Parallel()
	type obj struct {
		A int `json:"a"`
		B struct {
			C int `json:"c"`
		} `json:"b"`
	}
	tests := []struct {
		name    string
		in      string
		wantErr bool
	}{
		{"valid", `{"a":1,"b":{"c":2}}`, false},
		{"duplicate key", `{"a":1,"a":2}`, true},
		{"nested duplicate key", `{"b":{"c":1,"c":2}}`, true},
		{"unknown field", `{"a":1,"z":2}`, true},
		{"trailing data", `{"a":1} {}`, true},
		{"not json", `nope`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var o obj
			err := Unmarshal([]byte(tt.in), &o)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
