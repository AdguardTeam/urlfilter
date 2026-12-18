package lookup_test

import (
	"bufio"
	"bytes"
	"regexp"
	"testing"

	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/internal/lookup"
	"github.com/AdguardTeam/urlfilter/internal/ufcbor"
	"github.com/AdguardTeam/urlfilter/internal/uftest"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShortcutIndex_Add(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		want assert.BoolAssertionFunc
		name string
		text string
	}{{
		want: assert.False,
		name: "no_shortcuts",
		text: testRuleTextNoShortcutsTiny,
	}, {
		want: assert.False,
		name: "no_shortcuts_url",
		text: testRuleTextNoShortcutsURL,
	}, {
		want: assert.True,
		name: "success",
		text: testRuleText,
	}, {
		want: assert.True,
		name: "shortcut_length",
		text: testRuleShortcutLength + "\n",
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := newStorage(t, tc.text)
			idx := lookup.NewShortcutIndex()
			assertRuleIsAdded(t, idx, s, tc.want)
		})
	}
}

func TestShortcutIndex_AppendBinary(t *testing.T) {
	t.Parallel()

	s := newStorage(t, testRuleTextAll)
	idx := lookup.NewShortcutIndex()
	loadIndex(t, idx, s)

	data, err := idx.AppendBinary(nil)
	require.NoError(t, err)

	require.True(t, t.Run("valid_cbor", func(t *testing.T) {
		var v any
		err = cbor.Unmarshal(data, &v)
		require.NoError(t, err)
	}))

	require.True(t, t.Run("same_results", func(t *testing.T) {
		origStrg := newBaseFilterStorage(t)
		orig := lookup.NewShortcutIndex()
		loadIndex(t, orig, origStrg)

		var origData []byte
		origData, err = orig.AppendBinary(nil)
		require.NoError(t, err)

		decoded := lookup.NewShortcutIndex()
		err = decoded.UnmarshalBinary(origData)
		require.NoError(t, err)

		assertSameShortcutResults(t, orig, decoded)
	}))
}

// assertSameShortcutResults uses the AdGuard Base Filter to check if the two
// shortcut indexes issue the same results.
func assertSameShortcutResults(tb testing.TB, original, decoded *lookup.ShortcutIndex) {
	tb.Helper()

	requests := parseAdGuardBaseShortcutRequests(tb)
	for _, r := range requests {
		origRes := make([]filterlist.StorageID, 0, 2)
		origRes = original.AppendMatching(origRes, r)

		decRes := make([]filterlist.StorageID, 0, 2)
		decRes = decoded.AppendMatching(decRes, r)

		assert.Equalf(tb, origRes, decRes, "request: %+v\n", r)
	}
}

// shortcutRegexp is the regular expression used to extract a matching rule from
// a simple AdBlock rule of sufficient length.
var shortcutRegexp = regexp.MustCompilePOSIX(`^\|\|([^^]{5,})\^`)

// parseAdGuardBaseShortcutRequests returns filtering requests that can be used
// for matching the AdGuard Base Filter rules.
func parseAdGuardBaseShortcutRequests(tb testing.TB) (requests []*rules.Request) {
	tb.Helper()

	sc := bufio.NewScanner(bytes.NewReader(testBaseFilterData))
	for sc.Scan() {
		line := sc.Text()
		matches := shortcutRegexp.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		require.Len(tb, matches, 2)

		hostname := matches[1]
		require.NotEmpty(tb, hostname)

		r := &rules.Request{}
		rules.FillRequestForHostname(r, hostname)

		requests = append(requests, r)
	}

	require.NoError(tb, sc.Err())
	require.NotEmpty(tb, requests)

	return requests
}

func TestShortcutIndex_AppendMatching(t *testing.T) {
	t.Parallel()

	s := newStorage(t, testRuleTextAll)
	idx := lookup.NewShortcutIndex()
	loadIndex(t, idx, s)

	testCases := []struct {
		name   string
		urlStr string
		wantID filterlist.StorageID
	}{{
		name:   "no_match",
		urlStr: uftest.URLStrHostOther,
		wantID: filterlist.StorageID{},
	}, {
		name:   "match",
		urlStr: uftest.URLStrHost,
		wantID: filterlist.NewStorageID(1, 0),
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := rules.NewRequest(tc.urlStr, tc.urlStr, rules.TypeOther)
			assertMatch(t, idx, r, tc.wantID)
		})
	}
}

// testRuleShortcutLength is a rule with a shortcut of exactly shortcutLength
// characters.
const testRuleShortcutLength = "||ab.cd^"

func TestShortcutIndex_AppendMatching_shortcutLength(t *testing.T) {
	t.Parallel()

	s := newStorage(t, testRuleShortcutLength+"\n")
	idx := lookup.NewShortcutIndex()
	loadIndex(t, idx, s)

	// The shortcut is at the very end of the URLs of these requests.
	for _, hostname := range []string{"ab.cd", "www.ab.cd"} {
		t.Run(hostname, func(t *testing.T) {
			t.Parallel()

			r := rules.NewRequestForHostname(hostname)
			assertMatch(t, idx, r, filterlist.NewStorageID(1, 0))
		})
	}
}

func TestShortcutIndex_Add_notRuleID(t *testing.T) {
	t.Parallel()

	r, err := rules.NewNetworkRule(testRule, uftest.ListID1)
	require.NoError(t, err)

	idx := lookup.NewShortcutIndex()

	// IDs with a negative rule index are the index's own markers.
	assert.False(t, idx.Add(r, filterlist.NewStorageID(uftest.ListID1, -1)))
	assertMatch(t, idx, rules.NewRequestForHostname(uftest.Host), filterlist.StorageID{})
}

func TestShortcutIndex_Reset(t *testing.T) {
	t.Parallel()

	s := newBaseFilterStorage(t)

	fresh := lookup.NewShortcutIndex()
	loadIndex(t, fresh, s)

	reused := lookup.NewShortcutIndex()
	loadIndex(t, reused, newStorage(t, testRuleTextAll))
	reused.Reset()
	loadIndex(t, reused, s)

	assertSameShortcutResults(t, fresh, reused)
}

func TestShortcutIndex_UnmarshalBinary_invalid(t *testing.T) {
	t.Parallel()

	enc := ufcbor.NewEncoder()

	// appendIDs appends an encoded array of ids to orig.
	appendIDs := func(orig []byte, ids ...filterlist.StorageID) (res []byte) {
		res = enc.EncodeArrayStart(orig, uint64(len(ids)))
		for _, id := range ids {
			var err error
			res, err = id.AppendBinary(res)
			require.NoError(t, err)
		}

		return res
	}

	validID := filterlist.NewStorageID(uftest.ListID1, 0)
	scBytes := []byte("abcde")

	testCases := []struct {
		name string
		data []byte
	}{{
		name: "no_ids",
		data: appendIDs(enc.EncodeBytes(enc.EncodeMapStart(nil, 1), scBytes)),
	}, {
		name: "negative_rule_idx",
		data: appendIDs(
			enc.EncodeBytes(enc.EncodeMapStart(nil, 1), scBytes),
			filterlist.NewStorageID(uftest.ListID1, -1),
		),
	}, {
		name: "duplicate_shortcut",
		data: appendIDs(
			enc.EncodeBytes(
				appendIDs(enc.EncodeBytes(enc.EncodeMapStart(nil, 2), scBytes), validID),
				scBytes,
			),
			validID,
		),
	}, {
		name: "bad_shortcut_length",
		data: appendIDs(enc.EncodeBytes(enc.EncodeMapStart(nil, 1), []byte("abcd")), validID),
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			idx := lookup.NewShortcutIndex()
			assert.Error(t, idx.UnmarshalBinary(tc.data))
		})
	}
}

func TestShortcutIndex_UnmarshalBinary_partial(t *testing.T) {
	t.Parallel()

	enc := ufcbor.NewEncoder()

	validID := filterlist.NewStorageID(uftest.ListID1, 0)
	validIDData, err := validID.AppendBinary(nil)
	require.NoError(t, err)

	// The first shortcut is valid, the second one has no rules.
	data := enc.EncodeMapStart(nil, 2)
	data = enc.EncodeBytes(data, []byte("abcde"))
	data = append(enc.EncodeArrayStart(data, 1), validIDData...)
	data = enc.EncodeBytes(data, []byte("fghij"))
	data = enc.EncodeArrayStart(data, 0)

	idx := lookup.NewShortcutIndex()
	require.Error(t, idx.UnmarshalBinary(data))

	r := rules.NewRequest("https://abcde.example/", "", rules.TypeOther)
	assertMatch(t, idx, r, filterlist.StorageID{})
}

func BenchmarkShortcutIndex_AppendMatching(b *testing.B) {
	s := newStorage(b, testRuleTextAll)
	idx := lookup.NewShortcutIndex()
	loadIndex(b, idx, s)

	r := rules.NewRequest(uftest.URLStrHost, uftest.URLStrHost, rules.TypeOther)

	var gotIDs []filterlist.StorageID

	// Warmup to fill the slice and the pools.
	gotIDs = idx.AppendMatching(gotIDs[:0], r)

	b.ReportAllocs()
	for b.Loop() {
		gotIDs = idx.AppendMatching(gotIDs[:0], r)
	}

	require.Len(b, gotIDs, 1)

	assertMatch(b, idx, r, filterlist.NewStorageID(1, 0))

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter/internal/lookup
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkShortcutIndex_AppendMatching-16                         	18647641	        69.35 ns/op	       0 B/op	       0 allocs/op
}

func BenchmarkShortcutIndex_AppendMatching_baseFilter(b *testing.B) {
	s := newBaseFilterStorage(b)
	idx := lookup.NewShortcutIndex()
	loadIndex(b, idx, s)

	r := rules.NewRequest(testURLStrBaseFilterDomain, testURLStrBaseFilterDomain, rules.TypeOther)

	var gotIDs []filterlist.StorageID

	// Warmup to fill the slice and the pools.
	gotIDs = idx.AppendMatching(gotIDs[:0], r)

	b.ReportAllocs()
	for b.Loop() {
		gotIDs = idx.AppendMatching(gotIDs[:0], r)
	}

	matched := false
	for _, got := range gotIDs {
		r := s.RetrieveNetworkRule(got)
		require.NotNil(b, r)
		matched = matched || r.Text() == testRuleBaseFilterDomain
	}

	assert.True(b, matched)

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter/internal/lookup
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkShortcutIndex_AppendMatching_baseFilter-16              	 1763043	       674.4 ns/op	       0 B/op	       0 allocs/op
}

func BenchmarkShortcutIndex_init_baseFilter(b *testing.B) {
	s := newBaseFilterStorage(b)
	idx := lookup.NewShortcutIndex()

	// Warmup to fill the slice and the pools.
	loadIndex(b, idx, s)

	require.True(b, b.Run("add", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			idx.Reset()
			loadIndex(b, idx, s)
		}
	}))

	data, err := idx.AppendBinary(nil)
	require.NoError(b, err)

	var v any
	err = cbor.Unmarshal(data, &v)
	require.NoError(b, err)

	require.True(b, b.Run("unmarshal_binary", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			idx.Reset()
			err = idx.UnmarshalBinary(data)
		}

		require.NoError(b, err)
	}))

	// Most recent results:
	//	goos: windows
	//	goarch: amd64
	//	pkg: github.com/AdguardTeam/urlfilter/internal/lookup
	//	cpu: AMD Ryzen 7 5700X 8-Core Processor
	//	BenchmarkShortcutIndex_init_baseFilter/add-16                    	      15	  73419213 ns/op	59626280 B/op	  750434 allocs/op
	//	BenchmarkShortcutIndex_init_baseFilter/unmarshal_binary-16       	     177	   7033028 ns/op	 4648899 B/op	   66862 allocs/op
}
