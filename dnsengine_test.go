package urlfilter_test

import (
	"bufio"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/internal/geoip"
	"github.com/AdguardTeam/urlfilter/internal/uftest"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDNSEnginePriority(t *testing.T) {
	t.Parallel()

	rulesText := `@@||example.org^
127.0.0.1  example.org
`

	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	r, ok := dnsEngine.Match("example.org")
	require.True(t, ok)
	require.NotNil(t, r)
	require.NotNil(t, r.NetworkRule)

	assert.True(t, r.NetworkRule.Whitelist)
	assert.Nil(t, r.HostRulesV4)
	assert.Nil(t, r.HostRulesV6)
}

func TestDNSEngineMatchHostname(t *testing.T) {
	t.Parallel()

	rulesText := `||example.org^
||example2.org/*
||example3.org|
0.0.0.0 v4.com
127.0.0.1 v4.com
:: v6.com
127.0.0.1 v4and6.com
127.0.0.2 v4and6.com
::1 v4and6.com
::2 v4and6.com
`
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	require.NotNil(t, dnsEngine)

	r, ok := dnsEngine.Match("example.org")
	require.True(t, ok)

	assert.NotNil(t, r.NetworkRule)

	r, ok = dnsEngine.Match("example2.org")
	require.True(t, ok)

	assert.NotNil(t, r.NetworkRule)

	r, ok = dnsEngine.Match("example3.org")
	require.True(t, ok)

	assert.NotNil(t, r.NetworkRule)

	r, ok = dnsEngine.Match("v4.com")
	require.True(t, ok)
	require.Len(t, r.HostRulesV4, 2)

	assert.Equal(t, r.HostRulesV4[0].IP, netip.MustParseAddr("0.0.0.0"))
	assert.Equal(t, r.HostRulesV4[1].IP, testIPv4)

	r, ok = dnsEngine.Match("v6.com")
	require.True(t, ok)
	require.Len(t, r.HostRulesV6, 1)

	assert.Equal(t, r.HostRulesV6[0].IP, netip.MustParseAddr("::"))

	r, ok = dnsEngine.Match("v4and6.com")
	require.True(t, ok)
	require.Len(t, r.HostRulesV4, 2)
	require.Len(t, r.HostRulesV6, 2)

	assert.Equal(t, r.HostRulesV4[0].IP, testIPv4)
	assert.Equal(t, r.HostRulesV4[1].IP, anotherIPv4)
	assert.Equal(t, r.HostRulesV6[0].IP, testIPv6)
	assert.Equal(t, r.HostRulesV6[1].IP, anotherIPv6)

	_, ok = dnsEngine.Match("example.net")
	assert.False(t, ok)
}

func TestHostLevelNetworkRuleWithProtocol(t *testing.T) {
	t.Parallel()

	rulesText := "://example.org"
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	r, ok := dnsEngine.Match("example.org")
	assert.True(t, ok)
	assert.True(t, r.NetworkRule != nil)
}

func TestRegexp(t *testing.T) {
	t.Parallel()

	text := "/^stats?\\./"
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, text)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)

	res, ok := dnsEngine.Match("stats.test.com")
	assert.True(t, ok && res.NetworkRule.Text() == text)

	text = "@@/^stats?\\./"
	ruleStorage = newTestRuleStorage(t, uftest.ListID1, "||stats.test.com^\n"+text)
	dnsEngine = urlfilter.NewDNSEngine(ruleStorage)

	res, ok = dnsEngine.Match("stats.test.com")
	assert.True(t, ok && res.NetworkRule.Text() == text && res.NetworkRule.Whitelist)
}

func TestMultipleIPPerHost(t *testing.T) {
	t.Parallel()

	text := `1.1.1.1 example.org
2.2.2.2 example.org`
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, text)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)

	res, ok := dnsEngine.Match("example.org")
	require.True(t, ok)
	require.Equal(t, 2, len(res.HostRulesV4))
}

func TestClientTags(t *testing.T) {
	t.Parallel()

	rulesText := `||host1^$ctag=pc|printer
||host1^
||host2^$ctag=pc|printer
||host2^$ctag=pc|printer|router
||host3^$ctag=~pc|~router
||host4^$ctag=~pc|router
||host5^$ctag=pc|printer
||host5^$ctag=pc|printer,badfilter
||host6^$ctag=pc|printer
||host6^$badfilter
||host7^$ctag=~pc
||host7^$ctag=~pc,badfilter
`
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	// global rule
	res, ok := dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host1",
		ClientTags: container.NewSortedSliceSet("phone"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host1^", res.NetworkRule.Text())

	// $ctag rule overrides global rule
	res, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host1",
		ClientTags: container.NewSortedSliceSet("pc"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host1^$ctag=pc|printer", res.NetworkRule.Text())

	// 1 tag matches
	res, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host2",
		ClientTags: container.NewSortedSliceSet("phone", "printer"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host2^$ctag=pc|printer", res.NetworkRule.Text())

	// tags don't match
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host2",
		ClientTags: container.NewSortedSliceSet("phone"),
	})
	assert.False(t, ok)

	// tags don't match
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host2",
		ClientTags: container.NewSortedSliceSet[string](),
	})
	assert.False(t, ok)

	// 1 tag matches (exclusion)
	res, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host3",
		ClientTags: container.NewSortedSliceSet("phone", "printer"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host3^$ctag=~pc|~router", res.NetworkRule.Text())

	// 1 tag matches (exclusion)
	res, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host4",
		ClientTags: container.NewSortedSliceSet("phone", "router"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host4^$ctag=~pc|router", res.NetworkRule.Text())

	// tags don't match (exclusion)
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host3",
		ClientTags: container.NewSortedSliceSet("pc"),
	})
	assert.False(t, ok)

	// tags don't match (exclusion)
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host4",
		ClientTags: container.NewSortedSliceSet("pc", "router"),
	})
	assert.False(t, ok)

	// tags match but it's a $badfilter
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host5",
		ClientTags: container.NewSortedSliceSet("pc"),
	})
	assert.False(t, ok)

	// tags match and $badfilter rule disables global rule
	res, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host6",
		ClientTags: container.NewSortedSliceSet("pc"),
	})
	assert.True(t, ok)
	assert.NotNil(t, res.NetworkRule)
	assert.Equal(t, "||host6^$ctag=pc|printer", res.NetworkRule.Text())

	// tags match (exclusion) but it's a $badfilter
	_, ok = dnsEngine.MatchRequest(&urlfilter.DNSRequest{
		Hostname:   "host7",
		ClientTags: container.NewSortedSliceSet("phone"),
	})
	assert.False(t, ok)
}

func TestClient(t *testing.T) {
	t.Parallel()

	ruleTexts := []string{
		"||host0^$client=127.0.0.1",
		"||host1^$client=~127.0.0.1",
		"||host2^$client=2001::c0:ffee",
		"||host3^$client=~2001::c0:ffee",
		"||host4^$client=127.0.0.1/24",
		"||host5^$client=~127.0.0.1/24",
		"||host6^$client=2001::c0:ffee/120",
		"||host7^$client=~2001::c0:ffee/120",
		"||host8^$client='Frank\\'s laptop'",
		"||host9^$client=0.0.0.0",
		"||host10^$client=::",
	}
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, strings.Join(ruleTexts, "\n"))
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	testCases := []struct {
		req     *urlfilter.DNSRequest
		wantRes string
		name    string
	}{{
		req:     &urlfilter.DNSRequest{Hostname: "host0", ClientIP: testIPv4},
		wantRes: ruleTexts[0],
		name:    "match_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host0", ClientIP: anotherIPv4},
		wantRes: "",
		name:    "mismatch_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host1", ClientIP: testIPv4},
		wantRes: "",
		name:    "restricted_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host1", ClientIP: anotherIPv4},
		wantRes: ruleTexts[1],
		name:    "non_restricted_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host2", ClientIP: netip.MustParseAddr("2001::c0:ffee")},
		wantRes: ruleTexts[2],
		name:    "match_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host2", ClientIP: netip.MustParseAddr("2001::c0:ffef")},
		wantRes: "",
		name:    "mismatch_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host3", ClientIP: netip.MustParseAddr("2001::c0:ffee")},
		wantRes: "",
		name:    "restricted_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host3", ClientIP: netip.MustParseAddr("2001::c0:ffef")},
		wantRes: ruleTexts[3],
		name:    "non_restricted_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host4", ClientIP: netip.MustParseAddr("127.0.0.254")},
		wantRes: ruleTexts[4],
		name:    "match_ipv4_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host4", ClientIP: netip.MustParseAddr("127.0.1.1")},
		wantRes: "",
		name:    "mismatch_ipv4_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host5", ClientIP: netip.MustParseAddr("127.0.0.254")},
		wantRes: "",
		name:    "restricted_ipv4_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host5", ClientIP: netip.MustParseAddr("127.0.1.1")},
		wantRes: ruleTexts[5],
		name:    "non_restricted_ipv4_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host6", ClientIP: netip.MustParseAddr("2001::c0:ff07")},
		wantRes: ruleTexts[6],
		name:    "match_ipv6_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host6", ClientIP: netip.MustParseAddr("2001::c0:feee")},
		wantRes: "",
		name:    "mismatch_ipv6_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host7", ClientIP: netip.MustParseAddr("2001::c0:ff07")},
		wantRes: "",
		name:    "restricted_ipv6_subnet",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host7", ClientIP: netip.MustParseAddr("2001::c0:feee")},
		wantRes: ruleTexts[7],
		name:    "non_restricted_ipv6_subnet",
	}, {
		req: &urlfilter.DNSRequest{
			Hostname:          "host8",
			ClientIdentifiers: container.NewSortedSliceSet("Frank's laptop"),
		},
		wantRes: ruleTexts[8],
		name:    "match_name",
	}, {
		req: &urlfilter.DNSRequest{
			Hostname:          "host8",
			ClientIdentifiers: container.NewSortedSliceSet("Franks laptop"),
		},
		wantRes: "",
		name:    "mismatch_name",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host9", ClientIP: netip.IPv4Unspecified()},
		wantRes: ruleTexts[9],
		name:    "match_unspecified_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host9", ClientIP: testIPv4},
		wantRes: "",
		name:    "mismatch_unspecified_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host10"},
		wantRes: "",
		name:    "no_ipv4",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host10", ClientIP: netip.IPv6Unspecified()},
		wantRes: ruleTexts[10],
		name:    "match_unspecified_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host10", ClientIP: testIPv6},
		wantRes: "",
		name:    "mismatch_unspecified_ipv6",
	}, {
		req:     &urlfilter.DNSRequest{Hostname: "host10"},
		wantRes: "",
		name:    "no_ipv6",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res, ok := dnsEngine.MatchRequest(tc.req)
			if tc.wantRes == "" {
				assert.False(t, ok)
			} else {
				assertMatchRuleText(t, tc.wantRes, res, ok)
			}
		})
	}
}

func TestRespGeo_country(t *testing.T) {
	t.Parallel()

	ruleTexts := []string{
		"||host0^$respgeo=" + uftest.CountryFR,
		"||host1^$respgeo=~" + uftest.CountryFR,
		"||host2^$respgeo=" + uftest.CountryEmpty,
		"||host3^$respgeo=~" + uftest.CountryEmpty,
		"||host4^$respgeo=" + uftest.CountryFR + "|" + uftest.CountryDE,
		"||host5^$respgeo=" + uftest.CountryAS,
	}
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, strings.Join(ruleTexts, "\n"))
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	require.NotNil(t, dnsEngine)

	testCases := []struct {
		host    string
		country geoip.Country
		wantRes string
		name    string
	}{{
		host:    "host0",
		country: uftest.CountryFR,
		wantRes: ruleTexts[0],
		name:    "match",
	}, {
		host:    "host0",
		country: uftest.CountryDE,
		wantRes: "",
		name:    "mismatch",
	}, {
		host:    "host1",
		country: uftest.CountryFR,
		wantRes: "",
		name:    "restricted",
	}, {
		host:    "host1",
		country: uftest.CountryDE,
		wantRes: ruleTexts[1],
		name:    "non_restricted",
	}, {
		host:    "host2",
		country: geoip.CountryNone,
		wantRes: ruleTexts[2],
		name:    "match_empty",
	}, {
		host:    "host2",
		country: uftest.CountryFR,
		wantRes: "",
		name:    "mismatch_empty",
	}, {
		host:    "host3",
		country: geoip.CountryNone,
		wantRes: "",
		name:    "restricted_empty",
	}, {
		host:    "host3",
		country: uftest.CountryFR,
		wantRes: ruleTexts[3],
		name:    "non_restricted_empty",
	}, {
		host:    "host4",
		country: uftest.CountryFR,
		wantRes: ruleTexts[4],
		name:    "match_multiple",
	}, {
		host:    "host4",
		country: uftest.CountryDE,
		wantRes: ruleTexts[4],
		name:    "match_multiple_second",
	}, {
		host:    "host4",
		country: uftest.CountryRU,
		wantRes: "",
		name:    "mismatch_multiple",
	}, {
		host:    "host5",
		country: uftest.CountryAS,
		wantRes: ruleTexts[5],
		name:    "match_as_country",
	}, {
		host:    "host5",
		country: uftest.CountryFR,
		wantRes: "",
		name:    "mismatch_as_country",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := &urlfilter.DNSRequest{
				Hostname:        tc.host,
				ResponseCountry: tc.country,
				Answer:          true,
			}

			res, ok := dnsEngine.MatchRequest(req)
			if tc.wantRes == "" {
				assert.False(t, ok)
			} else {
				assertMatchRuleText(t, tc.wantRes, res, ok)
			}
		})
	}
}

func TestRespGeo_asn(t *testing.T) {
	t.Parallel()

	ruleTexts := []string{
		"||host0^$respgeo=" + uftest.ASN1Str,
		"||host1^$respgeo=~" + uftest.ASN1Str,
		"||host2^$respgeo=" + uftest.ASNEmptyStr,
		"||host3^$respgeo=~" + uftest.ASNEmptyStr,
		"||host4^$respgeo=" + uftest.ASN1Str + "|" + uftest.ASN2Str,
	}
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, strings.Join(ruleTexts, "\n"))
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	testCases := []struct {
		host    string
		wantRes string
		name    string
		asn     geoip.ASN
	}{{
		host:    "host0",
		asn:     uftest.ASN1,
		wantRes: ruleTexts[0],
		name:    "match",
	}, {
		host:    "host0",
		asn:     uftest.ASN2,
		wantRes: "",
		name:    "mismatch",
	}, {
		host:    "host1",
		asn:     uftest.ASN1,
		wantRes: "",
		name:    "restricted",
	}, {
		host:    "host1",
		asn:     uftest.ASN2,
		wantRes: ruleTexts[1],
		name:    "non_restricted",
	}, {
		host:    "host2",
		asn:     geoip.ASNNone,
		wantRes: ruleTexts[2],
		name:    "match_empty",
	}, {
		host:    "host2",
		asn:     uftest.ASN1,
		wantRes: "",
		name:    "mismatch_empty",
	}, {
		host:    "host3",
		asn:     geoip.ASNNone,
		wantRes: "",
		name:    "restricted_empty",
	}, {
		host:    "host3",
		asn:     uftest.ASN1,
		wantRes: ruleTexts[3],
		name:    "non_restricted_empty",
	}, {
		host:    "host4",
		asn:     uftest.ASN1,
		wantRes: ruleTexts[4],
		name:    "match_multiple",
	}, {
		host:    "host4",
		asn:     uftest.ASN2,
		wantRes: ruleTexts[4],
		name:    "match_multiple_second",
	}, {
		host:    "host4",
		asn:     99999,
		wantRes: "",
		name:    "mismatch_multiple",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := &urlfilter.DNSRequest{
				Hostname:    tc.host,
				ResponseASN: tc.asn,
				Answer:      true,
			}

			res, ok := dnsEngine.MatchRequest(req)
			if tc.wantRes == "" {
				assert.False(t, ok)
			} else {
				assertMatchRuleText(t, tc.wantRes, res, ok)
			}
		})
	}
}

func TestBadfilterRules(t *testing.T) {
	t.Parallel()

	rulesText := "||example.org^\n||example.org^$badfilter"
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	r, ok := dnsEngine.Match("example.org")
	assert.False(t, ok)
	assert.True(t, r.NetworkRule == nil && r.HostRulesV4 == nil && r.HostRulesV6 == nil)
}

func TestDNSEngine_MatchRequest_dnsType(t *testing.T) {
	t.Parallel()

	const rulesText = `
||simple^$dnstype=AAAA
||simple_case^$dnstype=aaaa
||reverse^$dnstype=~AAAA
||multiple^$dnstype=A|AAAA
||multiple_reverse^$dnstype=~A|~AAAA
||multiple_different^$dnstype=~A|AAAA
||simple_client^$client=127.0.0.1,dnstype=AAAA
||priority^$client=127.0.0.1
||priority^$client=127.0.0.1,dnstype=AAAA
`

	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	t.Run("simple", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{Hostname: "simple", DNSType: dns.TypeAAAA}
		_, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)
	})

	t.Run("simple_case", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{Hostname: "simple_case", DNSType: dns.TypeAAAA}
		_, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)
	})

	t.Run("reverse", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{Hostname: "reverse", DNSType: dns.TypeAAAA}
		_, ok := dnsEngine.MatchRequest(r)
		assert.False(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.True(t, ok)
	})

	t.Run("multiple", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{Hostname: "multiple", DNSType: dns.TypeAAAA}
		_, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r.DNSType = dns.TypeCNAME
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)
	})

	t.Run("multiple_reverse", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{
			Hostname: "multiple_reverse",
			DNSType:  dns.TypeAAAA,
		}

		_, ok := dnsEngine.MatchRequest(r)
		assert.False(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)

		r.DNSType = dns.TypeCNAME
		_, ok = dnsEngine.MatchRequest(r)
		assert.True(t, ok)
	})

	t.Run("multiple_different", func(t *testing.T) {
		t.Parallel()

		// Should be the same as simple.
		r := &urlfilter.DNSRequest{
			Hostname: "multiple_different",
			DNSType:  dns.TypeAAAA,
		}

		_, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r.DNSType = dns.TypeA
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)

		r.DNSType = dns.TypeCNAME
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)
	})

	t.Run("simple_client", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{
			Hostname: "simple_client",
			DNSType:  dns.TypeAAAA,
			ClientIP: testIPv4,
		}

		_, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)

		r = &urlfilter.DNSRequest{
			Hostname: "simple_client",
			DNSType:  dns.TypeAAAA,
			ClientIP: anotherIPv4,
		}
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)

		r = &urlfilter.DNSRequest{
			Hostname: "simple_client",
			DNSType:  dns.TypeA,
			ClientIP: testIPv4,
		}
		_, ok = dnsEngine.MatchRequest(r)
		assert.False(t, ok)
	})

	t.Run("priority", func(t *testing.T) {
		t.Parallel()

		r := &urlfilter.DNSRequest{
			Hostname: "priority",
			DNSType:  dns.TypeAAAA,
			ClientIP: testIPv4,
		}

		res, ok := dnsEngine.MatchRequest(r)
		assert.True(t, ok)
		assert.Contains(t, res.NetworkRule.Text(), "dnstype=")

		r = &urlfilter.DNSRequest{
			Hostname: "priority",
			DNSType:  dns.TypeA,
			ClientIP: testIPv4,
		}
		res, ok = dnsEngine.MatchRequest(r)
		assert.True(t, ok)
		assert.NotContains(t, res.NetworkRule.Text(), "dnstype=")
	})
}

func TestSlash(t *testing.T) {
	t.Parallel()

	ruleStorage := newTestRuleStorage(t, uftest.ListID1, "/$client=127.0.0.1")
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)
	assert.NotNil(t, dnsEngine)

	r, ok := dnsEngine.Match("example.org")
	assert.False(t, ok)
	assert.True(t, r.NetworkRule == nil && r.HostRulesV4 == nil && r.HostRulesV6 == nil)
}

func assertMatchRuleText(t *testing.T, rulesText string, rules *urlfilter.DNSResult, ok bool) {
	assert.True(t, ok)
	if ok {
		assert.NotNil(t, rules.NetworkRule)
		assert.Equal(t, rulesText, rules.NetworkRule.Text())
	}
}

// BenchmarkDNSEngine_heapAlloc is a benchmark used to measure changes in the
// heap-allocated memory during typical operation of a DNS engine.  It reports
// the following additional metrics:
//   - heap_initial_bytes/op: the average size of allocated heap objects before
//     doing anything.
//   - heap_after_compilation_bytes/op: the average size of allocated heap
//     objects after compiling rule lists.
//   - heap_after_matching_bytes/op: the average size of allocated heap objects
//     after matching a few requests with the engine.
//
// NOTE:  The precise values of the aforementioned metrics may vary from run to
// run.  Benchmark with --benchtime no less than 10s and --count no less than 11
// to get a better picture of the real changes in performance and discard the
// first warmup run.
func BenchmarkDNSEngine_heapAlloc(b *testing.B) {
	s := newDNSRuleStorage(b)
	matchingHostnames := parseAdGuardSDNHostnames(b)

	nonMatchingHostnames := []string{"non-matching.example"}

	benchCases := []struct {
		name           string
		wantAllMatched require.BoolAssertionFunc
		hostnames      []string
		numIter        int
	}{{
		name:           "1_matching",
		wantAllMatched: require.True,
		hostnames:      matchingHostnames,
		numIter:        1,
	}, {
		name:           "10_matching",
		wantAllMatched: require.True,
		hostnames:      matchingHostnames,
		numIter:        10,
	}, {
		name:           "100_matching",
		wantAllMatched: require.True,
		hostnames:      matchingHostnames,
		numIter:        100,
	}, {
		name:           "1_non_matching",
		wantAllMatched: require.False,
		hostnames:      nonMatchingHostnames,
		numIter:        1,
	}, {
		name:           "10_non_matching",
		wantAllMatched: require.False,
		hostnames:      nonMatchingHostnames,
		numIter:        10,
	}, {
		name:           "100_non_matching",
		wantAllMatched: require.False,
		hostnames:      nonMatchingHostnames,
		numIter:        100,
	}}

	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			m := &dnsEngineMeasurement{}

			allMatched := false
			b.ReportAllocs()
			for b.Loop() {
				allMatched = m.run(s, bc.hostnames, bc.numIter)
			}

			bc.wantAllMatched(b, allMatched)

			n := float64(b.N)

			b.ReportMetric(m.initialSum/n, "heap_initial_bytes/op")
			b.ReportMetric(m.afterCompilationSum/n, "heap_after_compilation_bytes/op")
			b.ReportMetric(m.afterMatchingSum/n, "heap_after_matching_bytes/op")
		})
	}

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkDNSEngine_heapAlloc/1_matching-16         	       3	 392231167 ns/op	 104265677 heap_after_compilation_bytes/op	 149440405 heap_after_matching_bytes/op	  96721213 heap_initial_bytes/op	150036322 B/op	 1450767 allocs/op
	//	BenchmarkDNSEngine_heapAlloc/10_matching-16        	       1	2605039700 ns/op	 149352896 heap_after_compilation_bytes/op	 149473520 heap_after_matching_bytes/op	 141779760 heap_initial_bytes/op	96490016 B/op	 2075951 allocs/op
	//	BenchmarkDNSEngine_heapAlloc/100_matching-16       	       1	21544868400 ns/op	 149386248 heap_after_compilation_bytes/op	 149543368 heap_after_matching_bytes/op	 141779824 heap_initial_bytes/op	666513000 B/op	16947518 allocs/op
	//	BenchmarkDNSEngine_heapAlloc/1_non_matching-16     	      18	  73210650 ns/op	 149402100 heap_after_compilation_bytes/op	 149405977 heap_after_matching_bytes/op	 141780031 heap_initial_bytes/op	33188093 B/op	  423527 allocs/op
	//	BenchmarkDNSEngine_heapAlloc/10_non_matching-16    	      16	  72529438 ns/op	 149437574 heap_after_compilation_bytes/op	 149441443 heap_after_matching_bytes/op	 141780359 heap_initial_bytes/op	33259103 B/op	  423548 allocs/op
	//	BenchmarkDNSEngine_heapAlloc/100_non_matching-16   	      15	  73904327 ns/op	 149425529 heap_after_compilation_bytes/op	 149429332 heap_after_matching_bytes/op	 141780503 heap_initial_bytes/op	33241893 B/op	  423728 allocs/op
}

// DNS filter paths for tests.
const (
	networkFilterPath = testResourcesDir + "/adguard_sdn_filter.txt"
	hostsPath         = testResourcesDir + "/hosts"
)

// newDNSRuleStorage returns new properly initialized rules storage with test
// data from the AdGuard SDN filter.  It also adds its Close method to tb's
// cleanup.
func newDNSRuleStorage(tb testing.TB) (ruleStorage *filterlist.RuleStorage) {
	tb.Helper()

	filterRuleList := ruleListFromPath(tb, networkFilterPath, uftest.ListID1)
	hostsRuleList := ruleListFromPath(tb, hostsPath, uftest.ListID2)
	ruleStorage, err := filterlist.NewRuleStorage([]filterlist.Interface{
		filterRuleList,
		hostsRuleList,
	})
	require.NoError(tb, err)

	testutil.CleanupAndRequireSuccess(tb, ruleStorage.Close)

	return ruleStorage
}

// adBlockRegexp is the regular expression used to extract a matching hostname
// from a simple AdBlock rule.
var adBlockRegexp = regexp.MustCompilePOSIX(`^\|\|([^^]+)\^$`)

// parseAdGuardSDNHostnames returns hostnames that can be used for matching the
// AdGuard Simplified Domain Names (SDN) filter.
func parseAdGuardSDNHostnames(tb testing.TB) (hostnames []string) {
	tb.Helper()

	// Firstly, extract some hostnames that can be easily checked against from
	// the SDN filter.
	netFile, err := os.Open(networkFilterPath)
	require.NoError(tb, err)
	// Do not use [testutil.CleanupAndRequireSuccess], because the file should
	// be closed by the end of this function.
	defer func() { require.NoError(tb, netFile.Close()) }()

	sc := bufio.NewScanner(netFile)
	for sc.Scan() {
		line := sc.Text()
		matches := adBlockRegexp.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		require.Len(tb, matches, 2)
		require.NotEmpty(tb, matches[1])

		hostnames = append(hostnames, matches[1])
	}

	require.NoError(tb, sc.Err())

	// Secondly, extract some hostnames from the hosts file.
	hostsFile, err := os.Open(hostsPath)
	require.NoError(tb, err)
	defer func() { require.NoError(tb, hostsFile.Close()) }()

	sc = bufio.NewScanner(hostsFile)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}

		_, hostname, ok := strings.Cut(line, " ")
		if ok && netutil.IsValidHostname(hostname) {
			hostnames = append(hostnames, hostname)
		}
	}

	require.NoError(tb, sc.Err())
	require.NotEmpty(tb, hostnames)

	return hostnames
}

// dnsEngineMeasurement emulates a life cycle of a DNS filtering engine.
type dnsEngineMeasurement struct {
	initialSum          float64
	afterCompilationSum float64
	afterMatchingSum    float64
}

// run performs a DNS engine life cycle.  s must not be nil.  numIter should be
// greater than zero.
func (m *dnsEngineMeasurement) run(
	s *filterlist.RuleStorage,
	hostnames []string,
	numIter int,
) (allMatched bool) {
	m.initialSum += heapAlloc()

	dnsEngine := urlfilter.NewDNSEngine(s)

	m.afterCompilationSum += heapAlloc()

	req := &urlfilter.DNSRequest{}
	res := &urlfilter.DNSResult{}

	allMatched = true
	for range numIter {
		for _, reqHostname := range hostnames {
			req.Hostname = reqHostname
			res.Reset()

			ok := dnsEngine.MatchRequestInto(req, res)
			allMatched = allMatched && ok
		}
	}

	m.afterMatchingSum += heapAlloc()

	// Don't let the engine be collected before the last measurement.
	runtime.KeepAlive(dnsEngine)

	return allMatched
}

func BenchmarkDNSEngine_Match(b *testing.B) {
	reqHostnames := uftest.RequestHostnames(b)

	ruleStorage := newDNSRuleStorage(b)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)

	// Warmup to fill the pools.
	var r *urlfilter.DNSResult
	var match bool
	for _, reqHostname := range reqHostnames {
		r, match = dnsEngine.Match(reqHostname)
	}

	b.ReportAllocs()
	for b.Loop() {
		for _, reqHostname := range reqHostnames {
			r, match = dnsEngine.Match(reqHostname)
		}
	}

	assert.NotNil(b, r)
	assert.True(b, match)

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkDNSEngine_Match-16                        	      30	  37714360 ns/op	 4550203 B/op	   96892 allocs/op
}

func BenchmarkDNSEngine_MatchRequestInto(b *testing.B) {
	reqHostnames := uftest.RequestHostnames(b)

	ruleStorage := newDNSRuleStorage(b)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)

	var match bool
	req := &urlfilter.DNSRequest{}
	res := &urlfilter.DNSResult{}

	// Warmup to fill the structs and the pools.
	for _, reqHostname := range reqHostnames {
		req.Hostname = reqHostname
		res.Reset()

		match = dnsEngine.MatchRequestInto(req, res)
	}

	b.ReportAllocs()
	for b.Loop() {
		for _, reqHostname := range reqHostnames {
			req.Hostname = reqHostname
			res.Reset()

			match = dnsEngine.MatchRequestInto(req, res)
		}
	}

	assert.True(b, match)

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkDNSEngine_MatchRequestInto-16             	      32	  36548475 ns/op	 2177073 B/op	   55942 allocs/op
}

func FuzzDNSEngine_Match(f *testing.F) {
	for _, seed := range []string{
		"",
		" ",
		"\n",
		"1",
		"127.0.0.1",
		"example.test",
	} {
		f.Add(seed)
	}

	rulesText := `||example.test^
||example2.test/*
0.0.0.0 v4.com
127.0.0.1 v4.com
:: v6.com
::1 v4and6.com
`

	ruleStorage := newTestRuleStorage(f, uftest.ListID1, rulesText)
	dnsEngine := urlfilter.NewDNSEngine(ruleStorage)

	f.Fuzz(func(t *testing.T, hostname string) {
		assert.NotPanics(t, func() {
			_, _ = dnsEngine.Match(hostname)
		}, hostname)
	})
}

// ruleListFromPath returns a rule list loaded from a file.
func ruleListFromPath(tb testing.TB, path string, id rules.ListID) (l *filterlist.Bytes) {
	tb.Helper()

	rulesText, err := os.ReadFile(path)
	require.NoError(tb, err)

	return filterlist.NewBytes(&filterlist.BytesConfig{
		RulesText:      rulesText,
		ID:             id,
		IgnoreCosmetic: true,
	})
}
