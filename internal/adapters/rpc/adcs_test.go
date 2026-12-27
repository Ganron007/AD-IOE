package rpc

import "testing"

func TestRequestCertificateRejectsTemplateInjectionBeforeDial(t *testing.T) {
	for _, tpl := range []string{
		"User\nSAN:upn=admin@lab.local",
		"User\rSAN:upn=admin@lab.local",
		"User\x00SAN:upn=admin@lab.local",
		"User:evil",
	} {
		_, err := RequestCertificate(CertRequestOptions{
			Host: "127.0.0.1", CAName: "LAB-CA", Template: tpl,
			OutCertPath: "unused.crt", OutKeyPath: "unused.key",
		})
		if err == nil {
			t.Fatalf("template %q was accepted", tpl)
		}
	}
}
