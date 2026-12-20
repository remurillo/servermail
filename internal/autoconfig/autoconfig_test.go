package autoconfig

import (
	"strings"
	"testing"
)

func TestMobileSyncAutodiscoverXML(t *testing.T) {
	xml := MobileSyncAutodiscoverXML("njal.es", "mail.njal.es", "robert@njal.es")
	for _, want := range []string{
		"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006",
		"<Type>MobileSync</Type>",
		"<Url>https://mail.njal.es/Microsoft-Server-ActiveSync</Url>",
		"<EMailAddress>robert@njal.es</EMailAddress>",
	} {
		if !strings.Contains(xml, want) {
			t.Fatalf("expected %q in MobileSyncAutodiscoverXML:\n%s", want, xml)
		}
	}
}
