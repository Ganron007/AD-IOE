package adcsops

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Ganron007/AD-IOE/internal/adapters/directory"
	"github.com/Ganron007/AD-IOE/internal/cli"
	"github.com/Ganron007/AD-IOE/internal/core/model"
	"github.com/Ganron007/AD-IOE/internal/core/policy"
	"github.com/Ganron007/AD-IOE/internal/core/rules"
	corews "github.com/Ganron007/AD-IOE/internal/core/workspace"
	"github.com/Ganron007/AD-IOE/internal/packs/operate/internal/oprun"
)

func runADCSInventory(args []string, posture bool, stdout, stderr io.Writer) int {
	name := "enum"
	if posture {
		name = "posture"
	}
	fs := newFlagSet(name, "usage: adioe-adcsops "+name+" [flags] --dc <host>", stderr)
	var c common
	register(fs, &c)
	var httpCAs cli.StringList
	fs.Var(&httpCAs, "http-enrollment-ca", "CA name/host exposing HTTP enrollment (repeatable)")
	weakBinding := fs.Bool("weak-cert-binding", false, "assert StrongCertificateBindingEnforcement < 2")
	noICPREncryption := fs.Bool("no-icpr-encryption", false, "assert ICertPassage RPC encryption is not required")
	if err := cli.ParseInterspersed(fs, args); err != nil {
		return cli.ExitUsage
	}
	if fs.NArg() != 0 || strings.TrimSpace(c.auth.DC) == "" {
		fmt.Fprintln(stderr, "error: flags only and --dc <host> is required")
		return cli.ExitUsage
	}
	host := strings.TrimSpace(c.auth.DC)
	endpoints := []policy.Endpoint{ldapEndpoint(host, c.port, c.auth.LDAPS)}
	endpoints = append(endpoints, kerberosEndpointsFor(c.auth, host)...)
	return oprun.ExecutePinned(oprun.Spec{
		Capability:   capFor("operate.adcsops."+name, "ADCS inventory and ESC posture", "medium", model.MutationRead),
		WorkspaceDir: c.wsDir, Authorized: c.authorized, DryRun: c.dryRun, Targets: []string{host},
		Endpoints: endpoints, Args: args,
	}, stdout, stderr, func(w *corews.Workspace, approved []policy.Endpoint) (string, []string, error) {
		pinnedKDC, pinnedRealms, kerr := pinnedKerberosFor(c.auth, approved, host)
		if kerr != nil {
			return "", nil, kerr
		}
		client, err := directory.Connect(directory.ConnectOptions{
			Host: host, DialHost: ldapDialHost(approved, host, c.auth), Port: c.port, Domain: c.auth.Domain, User: c.auth.User, Password: c.auth.Password, Hashes: c.auth.Hashes,
			UseLDAPS: c.auth.LDAPS, UseKerberos: c.auth.Kerberos, StartTLS: c.auth.StartTLS, InsecureSkipVerify: c.auth.Insecure,
			KDC: pinnedKDC, Realm: c.realmValue(), CCache: c.auth.CCache, Kirbi: c.auth.Kirbi,
			Keytab: c.auth.Keytab, AESKey: c.auth.AESKey, RealmKDCs: pinnedRealms,
		})
		if err != nil {
			return "", nil, err
		}
		defer client.Close()
		opts := directory.ADCSOptions{ArtifactID: "live", IncludeACLs: true, HTTPEnrollmentCAs: []string(httpCAs)}
		if *weakBinding {
			v := uint32(1)
			opts.StrongCertificateBindingEnforcement = &v
		}
		if *noICPREncryption {
			v := false
			opts.ICPREncryptionRequired = &v
		}
		entities, err := client.ADCSInventory(opts)
		if err != nil {
			return "", nil, err
		}
		findings := rules.DefaultRegistry().Evaluate(rules.Context{Entities: entities, Now: time.Now().UTC()})
		adcsFindings := findings[:0:0]
		for _, f := range findings {
			if strings.HasPrefix(f.RuleID, "ADCS-") {
				adcsFindings = append(adcsFindings, f)
			}
		}
		if c.jsonOut {
			if posture {
				_ = cli.WriteJSON(stdout, adcsFindings)
			} else {
				_ = cli.WriteJSON(stdout, struct {
					Entities []model.Entity  `json:"entities"`
					Findings []model.Finding `json:"findings"`
				}{Entities: entities, Findings: adcsFindings})
			}
		} else if posture {
			for _, f := range adcsFindings {
				fmt.Fprintf(stdout, "%s %s — %s\n", f.Severity, f.RuleID, f.Title)
			}
		} else {
			for _, e := range entities {
				switch e.Type {
				case "certificate_template":
					fmt.Fprintf(stdout, "template %-32s ESC1=%v ESC2=%v low_priv_enrollment=%v\n", e.Name,
						e.Data["enrollee_supplies_subject"] == true && (e.Data["client_auth"] == true || e.Data["any_purpose"] == true),
						e.Data["any_purpose"] == true, e.Data["low_priv_enrollment"] == true)
				case "ca":
					fmt.Fprintf(stdout, "ca %-32s edit_flags=%v http=%v\n", e.Name, e.Data["edit_flags"], e.Data["http_enrollment"])
				}
			}
		}
		return fmt.Sprintf("ADCS %s completed: %d entities, %d findings", name, len(entities), len(adcsFindings)), nil, nil
	})
}
