package urlfilter_test

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/AdguardTeam/golibs/testutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/internal/uftest"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testResourcesDir = "testdata"
	filterPath       = testResourcesDir + "/easylist.txt"
)

func TestEmptyNetworkEngine(t *testing.T) {
	t.Parallel()

	ruleStorage := newTestRuleStorage(t, uftest.ListID1, "")
	engine := urlfilter.NewNetworkEngine(ruleStorage)
	r := rules.NewRequest("http://example.org/", "", rules.TypeOther)
	rule, ok := engine.Match(r)
	assert.False(t, ok)
	assert.Nil(t, rule)
}

func TestMatchWhitelistRule(t *testing.T) {
	t.Parallel()

	r1 := "||example.org^$script"
	r2 := "@@http://example.org^"
	rulesText := strings.Join([]string{r1, r2}, "\n")
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	engine := urlfilter.NewNetworkEngine(ruleStorage)

	r := rules.NewRequest("http://example.org/", "", rules.TypeScript)
	rule, ok := engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
	assert.Equal(t, r2, rule.String())
}

func TestMatchImportantRule(t *testing.T) {
	t.Parallel()

	r1 := "||test2.example.org^$important"
	r2 := "@@||example.org^"
	r3 := "||test1.example.org^"
	rulesText := strings.Join([]string{r1, r2, r3}, "\n")
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, rulesText)
	engine := urlfilter.NewNetworkEngine(ruleStorage)

	r := rules.NewRequest("http://example.org/", "", rules.TypeOther)
	rule, ok := engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
	assert.Equal(t, r2, rule.String())

	r = rules.NewRequest("http://test1.example.org/", "", rules.TypeOther)
	rule, ok = engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
	assert.Equal(t, r2, rule.String())

	r = rules.NewRequest("http://test2.example.org/", "", rules.TypeOther)
	rule, ok = engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
	assert.Equal(t, r1, rule.String())
}

func TestMatchSourceRule(t *testing.T) {
	t.Parallel()

	ruleText := "|https://$image,media,script,third-party,domain=~feedback.pornhub.com|pornhub.com|redtube.com|redtube.com.br|tube8.com|tube8.es|tube8.fr|youporn.com|youporngay.com"
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, ruleText)
	engine := urlfilter.NewNetworkEngine(ruleStorage)

	url := "https://ci.phncdn.com/videos/201809/25/184777011/original/(m=ecuKGgaaaa)(mh=VSmV9NL_iouBcWJJ)4.jpg"
	sourceURL := "https://www.pornhub.com/view_video.php?viewkey=ph5be89d11de4b0"

	r := rules.NewRequest(url, sourceURL, rules.TypeImage)
	rule, ok := engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
}

func TestMatchSimplePattern(t *testing.T) {
	t.Parallel()

	// Simple pattern rule
	ruleText := "_prebid_"
	ruleStorage := newTestRuleStorage(t, uftest.ListID1, ruleText)
	engine := urlfilter.NewNetworkEngine(ruleStorage)

	url := "https://ap.lijit.com/rtb/bid?src=prebid_prebid_1.35.0"
	sourceURL := "https://www.drudgereport.com/"

	r := rules.NewRequest(url, sourceURL, rules.TypeXmlhttprequest)
	rule, ok := engine.Match(r)
	assert.True(t, ok)
	assert.NotNil(t, rule)
}

func TestNetworkEngine_AppendAllMatching_duplicates(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name      string
		ruleText  string
		url       string
		sourceURL string
	}{{
		// The shortcut "ab.cd" is twice in the URL.
		name:      "shortcut",
		ruleText:  "||ab.cd^",
		url:       "https://ab.cd/ab.cd",
		sourceURL: "",
	}, {
		// Both permitted domains are domains of the source.
		name:      "domain",
		ruleText:  "/ads$domain=example.org|sub.example.org",
		url:       "https://ads.example/ads",
		sourceURL: "https://sub.example.org/",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := newTestRuleStorage(t, uftest.ListID1, tc.ruleText)
			engine := urlfilter.NewNetworkEngine(s)

			r := rules.NewRequest(tc.url, tc.sourceURL, rules.TypeOther)
			got := engine.AppendAllMatching(nil, r)
			require.Len(t, got, 1)

			assert.Equal(t, tc.ruleText, got[0].String())
		})
	}
}

// BenchmarkNetworkEngine_heapAlloc is a benchmark used to measure changes in
// the heap-allocated memory during typical operation of a network engine.  It
// reports the following additional metrics:
//   - heap_initial_bytes/op: the average size of allocated heap objects before
//     doing anything.
//   - heap_after_compilation_bytes/op: the average size of allocated heap
//     objects after compiling rule lists.
//   - heap_after_matching_bytes/op: the average size of allocated heap objects
//     after matching a few requests with the engine.
//
// NOTE:  The precise values of the aforementioned metrics may vary from run to
// run.  Benchmark with --benchtime no less than 10s and --count no less than 10
// to get a better picture of the real changes in performance.
func BenchmarkNetworkEngine_heapAlloc(b *testing.B) {
	var matchingRequests []*rules.Request
	easyListRequests := uftest.ParseRequests(b)
	for _, req := range easyListRequests {
		req := rules.NewRequest(req.URL, req.FrameURL, reqTypeToInternal(req.RequestType))
		matchingRequests = append(matchingRequests, req)
	}

	nonMatchingRequests := []*rules.Request{{}}
	rules.FillRequestForHostname(nonMatchingRequests[0], "non-matching.example")

	benchCases := []struct {
		name          string
		wantMatchOnce require.BoolAssertionFunc
		requests      []*rules.Request
		numIter       int
	}{{
		name:          "1_matching",
		wantMatchOnce: require.True,
		requests:      matchingRequests,
		numIter:       1,
	}, {
		name:          "10_matching",
		wantMatchOnce: require.True,
		requests:      matchingRequests,
		numIter:       10,
	}, {
		name:          "100_matching",
		wantMatchOnce: require.True,
		requests:      matchingRequests,
		numIter:       100,
	}, {
		name:          "1_non_matching",
		wantMatchOnce: require.False,
		requests:      nonMatchingRequests,
		numIter:       1,
	}, {
		name:          "10_non_matching",
		wantMatchOnce: require.False,
		requests:      nonMatchingRequests,
		numIter:       10,
	}, {
		name:          "100_non_matching",
		wantMatchOnce: require.False,
		requests:      nonMatchingRequests,
		numIter:       100,
	}}

	for _, bc := range benchCases {
		b.Run(bc.name, func(b *testing.B) {
			m := &networkEngineMeasurement{}

			b.ReportAllocs()
			for b.Loop() {
				m.run(b, bc.requests, bc.numIter, bc.wantMatchOnce)
			}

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
	//	BenchmarkNetworkEngine_heapAlloc/1_matching-16     	       3	 362883400 ns/op	  18828139 heap_after_compilation_bytes/op	  28123877 heap_after_matching_bytes/op	  15064453 heap_initial_bytes/op	50366536 B/op	  436823 allocs/op
	//	BenchmarkNetworkEngine_heapAlloc/10_matching-16    	       1	3080689600 ns/op	  18830336 heap_after_compilation_bytes/op	  28310944 heap_after_matching_bytes/op	  15065056 heap_initial_bytes/op	55557064 B/op	  484343 allocs/op
	//	BenchmarkNetworkEngine_heapAlloc/100_matching-16   	       1	30661133300 ns/op	  18829920 heap_after_compilation_bytes/op	  28217120 heap_after_matching_bytes/op	  15065832 heap_initial_bytes/op	101871664 B/op	  957971 allocs/op
	//	BenchmarkNetworkEngine_heapAlloc/1_non_matching-16 	      28	  46468079 ns/op	  18829691 heap_after_compilation_bytes/op	  18831741 heap_after_matching_bytes/op	  15066084 heap_initial_bytes/op	32196658 B/op	  294555 allocs/op
	//	BenchmarkNetworkEngine_heapAlloc/10_non_matching-16         	      21	  49842195 ns/op	  18830292 heap_after_compilation_bytes/op	  18832427 heap_after_matching_bytes/op	  15066749 heap_initial_bytes/op	32197112 B/op	  294557 allocs/op
	//	BenchmarkNetworkEngine_heapAlloc/100_non_matching-16        	      24	  47848021 ns/op	  18831642 heap_after_compilation_bytes/op	  18833872 heap_after_matching_bytes/op	  15068161 heap_initial_bytes/op	32197175 B/op	  294557 allocs/op
}

// networkEngineMeasurement emulates a life cycle of a network filtering engine.
type networkEngineMeasurement struct {
	initialSum          float64
	afterCompilationSum float64
	afterMatchingSum    float64
}

// run performs a network engine life cycle.  Items of requests must not be nil.
func (m *networkEngineMeasurement) run(
	tb testing.TB,
	requests []*rules.Request,
	numIter int,
	mustMatchOnce require.BoolAssertionFunc,
) {
	tb.Helper()

	m.initialSum += heapAlloc()

	e := newTestNetworkEngine(tb)

	m.afterCompilationSum += heapAlloc()

	matchedOnce := false
	for range numIter {
		for _, req := range requests {
			_, ok := e.Match(req)
			matchedOnce = matchedOnce || ok
		}
	}

	mustMatchOnce(tb, matchedOnce)

	m.afterMatchingSum += heapAlloc()

	// Don't let the engine be collected before the last measurement.
	runtime.KeepAlive(e)
}

// reqTypeToInternal converts a string value from requests.json to a valid
// RequestType.  This maps puppeteer types to WebRequest types.
func reqTypeToInternal(s string) (t rules.RequestType) {
	switch s {
	case "document":
		// Consider document requests as sub_document.  This is because the
		// request dataset does not contain sub_frame or main_frame but only
		// 'document'.
		return rules.TypeSubdocument
	case "stylesheet":
		return rules.TypeStylesheet
	case "font":
		return rules.TypeFont
	case "image":
		return rules.TypeImage
	case "media":
		return rules.TypeMedia
	case "script":
		return rules.TypeScript
	case "xhr", "fetch":
		return rules.TypeXmlhttprequest
	case "websocket":
		return rules.TypeWebsocket
	default:
		return rules.TypeOther
	}
}

func FuzzNetworkEngine_Match(f *testing.F) {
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

	rulesText := "||example.test^"

	lists := []filterlist.Interface{
		filterlist.NewString(&filterlist.StringConfig{
			RulesText:      rulesText,
			ID:             uftest.ListID1,
			IgnoreCosmetic: true,
		}),
	}

	ruleStorage, err := filterlist.NewRuleStorage(lists)
	require.NoError(f, err)

	testutil.CleanupAndRequireSuccess(f, ruleStorage.Close)

	engine := urlfilter.NewNetworkEngine(ruleStorage)

	f.Fuzz(func(t *testing.T, host string) {
		assert.NotPanics(t, func() {
			_, _ = engine.Match(rules.NewRequestForHostname(host))
		})
	})
}

// newTestNetworkEngine returns a new *NetworkEngine initialized with the rules
// from EasyList.
func newTestNetworkEngine(tb testing.TB) (engine *urlfilter.NetworkEngine) {
	tb.Helper()

	filterBytes, err := os.ReadFile(filterPath)
	require.NoError(tb, err)

	lists := []filterlist.Interface{
		filterlist.NewBytes(&filterlist.BytesConfig{
			RulesText:      filterBytes,
			ID:             uftest.ListID1,
			IgnoreCosmetic: true,
		}),
	}

	s, err := filterlist.NewRuleStorage(lists)
	require.NoError(tb, err)

	return urlfilter.NewNetworkEngine(s)
}
