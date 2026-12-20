package autoconfig

import (
	"fmt"
	"html"
)

// ThunderbirdXML devuelve el XML estándar /.well-known/autoconfig/mail/config-v1.1.xml.
func ThunderbirdXML(domainName, mailHostname string) string {
	d := html.EscapeString(domainName)
	h := html.EscapeString(mailHostname)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="%s">
    <domain>%s</domain>
    <displayName>%s Mail</displayName>
    <displayShortName>%s</displayShortName>
    <incomingServer type="imap">
      <hostname>%s</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>%s</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>password-cleartext</authentication>
      <username>%%EMAILADDRESS%%</username>
    </outgoingServer>
  </emailProvider>
</clientConfig>
`, d, d, d, d, h, h)
}

// OutlookAutodiscoverXML devuelve la respuesta estándar /autodiscover/autodiscover.xml.
func OutlookAutodiscoverXML(domainName, mailHostname, emailAddress string) string {
	d := html.EscapeString(domainName)
	h := html.EscapeString(mailHostname)
	e := html.EscapeString(emailAddress)
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>IMAP</Type>
        <Server>%s</Server>
        <Port>993</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>%s</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>%s</Server>
        <Port>587</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>%s</LoginName>
        <SPA>off</SPA>
        <Encryption>TLS</Encryption>
        <AuthRequired>on</AuthRequired>
        <UsePOPAuth>on</UsePOPAuth>
        <SMTPLast>off</SMTPLast>
      </Protocol>
    </Account>
    <User>
      <DisplayName>%s</DisplayName>
    </User>
  </Response>
</Autodiscover>
`, h, e, h, e, d)
}

// MobileSyncAutodiscoverXML devuelve la respuesta /autodiscover/autodiscover.xml
// para clientes Exchange ActiveSync (Samsung Mail, Android, iOS, Outlook).
func MobileSyncAutodiscoverXML(domainName, mailHostname, emailAddress string) string {
	d := html.EscapeString(domainName)
	h := html.EscapeString(mailHostname)
	e := html.EscapeString(emailAddress)
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006">
    <Culture>es:es</Culture>
    <User>
      <DisplayName>%s</DisplayName>
      <EMailAddress>%s</EMailAddress>
    </User>
    <Action>
      <Settings>
        <Server>
          <Type>MobileSync</Type>
          <Url>https://%s/Microsoft-Server-ActiveSync</Url>
          <Name>https://%s/Microsoft-Server-ActiveSync</Name>
        </Server>
      </Settings>
    </Action>
  </Response>
</Autodiscover>
`, d, e, h, h)
}

// AppleMobileConfig devuelve un perfil .mobileconfig descargable para iOS y macOS.
func AppleMobileConfig(domainName, mailHostname, emailAddress string) string {
	d := html.EscapeString(domainName)
	h := html.EscapeString(mailHostname)
	e := html.EscapeString(emailAddress)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>EmailAccountDescription</key>
      <string>%s Mail</string>
      <key>EmailAccountType</key>
      <string>EmailTypeIMAP</string>
      <key>EmailAddress</key>
      <string>%s</string>
      <key>IncomingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>IncomingMailServerHostName</key>
      <string>%s</string>
      <key>IncomingMailServerPortNumber</key>
      <integer>993</integer>
      <key>IncomingMailServerUseSSL</key>
      <true/>
      <key>IncomingMailServerUsername</key>
      <string>%s</string>
      <key>OutgoingMailServerAuthentication</key>
      <string>EmailAuthPassword</string>
      <key>OutgoingMailServerHostName</key>
      <string>%s</string>
      <key>OutgoingMailServerPortNumber</key>
      <integer>587</integer>
      <key>OutgoingMailServerUseSSL</key>
      <true/>
      <key>OutgoingMailServerUsername</key>
      <string>%s</string>
      <key>OutgoingPasswordSameAsIncomingPassword</key>
      <true/>
      <key>PayloadDescription</key>
      <string>Configuración automática de correo para %s</string>
      <key>PayloadDisplayName</key>
      <string>%s</string>
      <key>PayloadIdentifier</key>
      <string>com.servermail.mail.%s</string>
      <key>PayloadType</key>
      <string>com.apple.mail.managed</string>
      <key>PayloadUUID</key>
      <string>servermail-mail-%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>Correo %s</string>
  <key>PayloadIdentifier</key>
  <string>com.servermail.profile.%s</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>servermail-profile-%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, d, e, h, e, h, e, d, d, d, d, d, d, d)
}
