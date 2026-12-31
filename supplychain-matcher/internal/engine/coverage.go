package engine

import (
	"slices"
	"strings"
	"sync"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/binary"
	"github.com/kguardian-dev/kguardian/supplychain-matcher/internal/wire"
)

// What a match says nothing about. No finding for a package means that no
// advisory names it, and that is only worth something where there are advisories
// it could have been named in. Everything else is told apart here, so that it is
// not taken for a package without vulnerabilities.

// programCPEs: the names the NVD knows upstream programs by, for the PURLs Syft
// gives a program that no package manager installed (the node of the node image,
// the python of the python image). No ecosystem has advisories for them.
var programCPEs = sync.OnceValue(func() map[string][]cpe.CPE {
	all := map[string][]cpe.CPE{}
	// Syft tells the Javas apart inside one classifier, where they cannot be read.
	for _, name := range []string{"openjdk", "jre", "jdk"} {
		all["oracle/"+name] = []cpe.CPE{cpe.Must("cpe:2.3:a:oracle:"+name+":*:*:*:*:*:*:*:*", cpe.NVDDictionaryLookupSource)}
	}
	for _, c := range binary.DefaultClassifiers() {
		// The others belong to an ecosystem that has its own advisories.
		if c.PURL.Type != packageurl.TypeGeneric || len(c.CPEs) == 0 {
			continue
		}
		k := programKey(c.PURL)
		for _, name := range c.CPEs {
			if !slices.ContainsFunc(all[k], func(x cpe.CPE) bool { return x.Attributes == name.Attributes }) {
				all[k] = append(all[k], name)
			}
		}
	}
	return all
})

func programKey(p packageurl.PackageURL) string {
	return strings.ToLower(p.Namespace + "/" + p.Name)
}

// nameProgram gives p the CPEs of the upstream program its PURL names.
func nameProgram(p *pkg.Package) {
	if len(p.CPEs) > 0 || p.PURL == "" || !hasVersion(p.Version) {
		return
	}
	u, err := packageurl.FromString(p.PURL)
	if err != nil || u.Type != packageurl.TypeGeneric {
		return
	}
	for _, c := range programCPEs()[programKey(u)] {
		c.Attributes.Version = p.Version
		p.CPEs = append(p.CPEs, c)
	}
}

// withoutVersion: the NVD's entry names the program and no version, which is how
// it files a mistake in one distribution's packaging (CVE-2017-8806, PostgreSQL
// on Debian) or a report nobody could confirm. It says nothing of this version.
func withoutVersion(m match.Match) bool {
	return m.Vulnerability.Namespace == "nvd:cpe" &&
		(m.Vulnerability.Constraint == nil || m.Vulnerability.Constraint.Value() == "")
}

func hasVersion(v string) bool {
	return v != "" && !strings.EqualFold(v, "unknown")
}

// distroTypes are matched with the advisories of their distribution.
var distroTypes = map[syftPkg.Type]bool{
	syftPkg.ApkPkg: true, syftPkg.DebPkg: true, syftPkg.RpmPkg: true, syftPkg.AlpmPkg: true, syftPkg.PortagePkg: true,
}

// ecosystems are the other types that the database has advisories for.
var ecosystems = map[syftPkg.Type]bool{
	syftPkg.BitnamiPkg: true, syftPkg.DartPubPkg: true, syftPkg.DotnetPkg: true, syftPkg.GemPkg: true,
	syftPkg.GithubActionPkg: true, syftPkg.GithubActionWorkflowPkg: true, syftPkg.GoModulePkg: true,
	syftPkg.HexPkg: true, syftPkg.JavaPkg: true, syftPkg.JenkinsPluginPkg: true, syftPkg.NpmPkg: true,
	syftPkg.PhpComposerPkg: true, syftPkg.PythonPkg: true, syftPkg.RustPkg: true, syftPkg.SwiftPkg: true,
}

// notCompared says why nothing can be said of p, or "".
func notCompared(p *pkg.Package, known func(*distro.Distro) bool) string {
	switch {
	case !hasVersion(p.Version):
		return wire.NoVersion
	case distroTypes[p.Type] && (p.Distro == nil || !known(p.Distro)):
		return wire.NoDistro
	case !distroTypes[p.Type] && !ecosystems[p.Type] && len(p.CPEs) == 0:
		return wire.NoAdvisories
	}
	return ""
}

// forWindows: a launcher for Windows, as Python's tools carry one for each
// platform. It cannot run here.
func forWindows(c wire.Component) bool {
	return len(c.FilePaths) > 0 && !slices.ContainsFunc(c.FilePaths, func(p string) bool {
		return !strings.HasSuffix(strings.ToLower(p), ".exe")
	})
}

// pastSupport says when a distribution stopped getting advisories. Grype's own
// look-up is by the exact release, and its data for Debian and the like is by the
// major one: it knows Debian 9 and not 9.12.
func pastSupport(os v6.OperatingSystemStoreReader) func(*distro.Distro) *time.Time {
	return func(d *distro.Distro) *time.Time {
		spec := v6.OSSpecifier{
			Name: d.Name(), MajorVersion: d.MajorVersion(), MinorVersion: d.MinorVersion(),
			RemainingVersion: d.RemainingVersion(), LabelVersion: d.LabelVersion(),
			DisableAliasing: true, DisableFallback: true,
		}
		found, _ := os.GetOperatingSystems(spec)
		if len(found) == 0 && spec.MinorVersion != "" {
			spec.MinorVersion, spec.RemainingVersion = "", ""
			found, _ = os.GetOperatingSystems(spec)
			found = slices.DeleteFunc(found, func(o v6.OperatingSystem) bool { return o.MinorVersion != "" })
		}
		for _, o := range found {
			if o.EOLDate != nil {
				return o.EOLDate
			}
		}
		return nil
	}
}

// distroLookup says whether the database has a distribution at all, which Grype
// asks itself and does not tell. A failed look-up is not an answer.
func distroLookup(os v6.OperatingSystemStoreReader) func(*distro.Distro) bool {
	return func(d *distro.Distro) bool {
		found, err := os.GetOperatingSystems(v6.OSSpecifier{
			Name: d.Name(), MajorVersion: d.MajorVersion(), MinorVersion: d.MinorVersion(),
			RemainingVersion: d.RemainingVersion(), LabelVersion: d.LabelVersion(),
		})
		return err != nil || len(found) > 0
	}
}

// prepare names the upstream programs among pkgs, and lists what a match of them
// will say nothing about.
func prepare(pkgs []pkg.Package, cs []wire.Component, known func(*distro.Distro) bool) wire.NotCompared {
	skip := map[string]bool{}
	for _, c := range cs {
		if forWindows(c) {
			skip[c.Name+"\x00"+c.Version] = true
		}
	}
	var out wire.NotCompared
	for i := range pkgs {
		p := &pkgs[i]
		nameProgram(p)
		why := notCompared(p, known)
		if why == "" || skip[p.Name+"\x00"+p.Version] {
			continue
		}
		out.Total++
		if len(out.Packages) < wire.MaxNotCompared {
			out.Packages = append(out.Packages, wire.NotComparedPackage{Name: p.Name, Version: p.Version, Why: why})
		}
	}
	return out
}
