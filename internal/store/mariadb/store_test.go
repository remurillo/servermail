package mariadb

import (
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestNormalizeDSNEnablesClientFoundRows(t *testing.T) {
	cases := []struct {
		name            string
		in              string
		wantParseTime   bool
		wantFoundRows   bool
		wantMultiStmt   bool
		wantCharsetUTF8 bool
	}{
		{
			name:            "plain DSN without query params",
			in:              "servermail:secret@tcp(127.0.0.1:3306)/servermail",
			wantParseTime:   true,
			wantFoundRows:   true,
			wantMultiStmt:   true,
			wantCharsetUTF8: true,
		},
		{
			name:            "DSN with existing params but no parseTime or clientFoundRows",
			in:              "servermail:secret@tcp(127.0.0.1:3306)/servermail?loc=UTC",
			wantParseTime:   true,
			wantFoundRows:   true,
			wantMultiStmt:   true,
			wantCharsetUTF8: true,
		},
		{
			name:          "DSN already containing parseTime",
			in:            "servermail:secret@tcp(127.0.0.1:3306)/servermail?parseTime=true",
			wantParseTime: true,
			wantFoundRows: true,
		},
		{
			name:          "DSN explicitly disabling clientFoundRows is respected",
			in:            "servermail:secret@tcp(127.0.0.1:3306)/servermail?parseTime=true&clientFoundRows=false",
			wantParseTime: true,
			wantFoundRows: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeDSN(tc.in)
			cfg, err := mysql.ParseDSN(got)
			if err != nil {
				t.Fatalf("mysql.ParseDSN(%q) returned error: %v", got, err)
			}
			if cfg.ParseTime != tc.wantParseTime {
				t.Errorf("ParseTime = %v, want %v (dsn=%q)", cfg.ParseTime, tc.wantParseTime, got)
			}
			if cfg.ClientFoundRows != tc.wantFoundRows {
				t.Errorf("ClientFoundRows = %v, want %v (dsn=%q)", cfg.ClientFoundRows, tc.wantFoundRows, got)
			}
			if tc.wantMultiStmt && !cfg.MultiStatements {
				t.Errorf("MultiStatements = false, want true (dsn=%q)", got)
			}
			if tc.wantCharsetUTF8 && cfg.Params["charset"] != "utf8mb4" {
				t.Errorf("charset = %q, want utf8mb4 (dsn=%q)", cfg.Params["charset"], got)
			}
		})
	}
}
