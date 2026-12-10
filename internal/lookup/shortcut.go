package lookup

import (
	"encoding"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/syncutil"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/internal/ufcbor"
	"github.com/AdguardTeam/urlfilter/internal/ufencoding"
	"github.com/AdguardTeam/urlfilter/rules"
)

// shortcutLength is the fixed length used to form URL "shortcuts".
const shortcutLength = 5

// shortcut is a single shortcut: its shortcutLength bytes packed into an
// integer, the first byte being the most significant, so that shortcuts sort
// like strings.  Integer keys use the fastest map implementation and contain no
// pointers, so the index doesn't keep the texts of the rules in memory.
type shortcut uint64

// shortcutMask is the mask of the bytes of a shortcut.
const shortcutMask shortcut = 1<<(8*shortcutLength) - 1

// newShortcut returns the shortcut at the beginning of s.  len(s) must not be
// less than shortcutLength.
func newShortcut[T string | []byte](s T) (sc shortcut) {
	for i := range shortcutLength {
		sc = sc<<8 | shortcut(s[i])
	}

	return sc
}

// appendBytes appends the bytes of sc to orig and returns it.
func (sc shortcut) appendBytes(orig []byte) (res []byte) {
	res = orig
	for i := shortcutLength - 1; i >= 0; i-- {
		res = append(res, byte(sc>>(8*i)))
	}

	return res
}

// multipleID returns the marker that [ShortcutIndex.rules] contains for a
// shortcut with more than one rule, whose IDs are at index i in
// [ShortcutIndex.multiple].  Its rule index is negative, so that no rule has
// it, see [filterlist.NewStorageID].  i must not be negative.
func multipleID(i int) (id filterlist.StorageID) {
	return filterlist.NewStorageID(0, -int64(i)-1)
}

// multipleIdx returns the index in [ShortcutIndex.multiple] for id from
// [ShortcutIndex.rules].  ok is false if id is the ID of a rule.
func multipleIdx(id filterlist.StorageID) (i int, ok bool) {
	ruleIdx := id.RuleIdx()
	if ruleIdx >= 0 {
		return 0, false
	}

	return int(-ruleIdx - 1), true
}

// ShortcutIndex is an index that relies on the rule shortcuts to quickly find
// matching rules:
//
//  1. From the rule, it extracts the longest substring without special
//     characters; this string is the [shortcut].
//  2. It uses a sliding window of [shortcutLength] and puts it into its map.
//  3. When it matches a request, it takes all substrings of length
//     [shortcutsLength] from it and checks if there are any rules in the map.
//
// NOTE: only the rules with a shortcut are eligible for this index.
//
// TODO(a.garipov):  Consider all non-regexp rules as having shortcuts?
type ShortcutIndex struct {
	// shortcutsPool contains slices of shortcuts for reuse.
	shortcutsPool *syncutil.Pool[[]shortcut]

	// rules is the index of a shortcut to the ID of its rule.  For the
	// shortcuts that have more than one rule, the ID is a marker for their IDs
	// in multiple, see [multipleID].  Most shortcuts have one rule, so keeping
	// its ID in the map saves a slice for each of them, and most lookups need
	// one map.
	rules map[shortcut]filterlist.StorageID

	// multiple contains the IDs of the rules of the shortcuts that have more
	// than one rule.  Finding them by their index in it rather than by
	// shortcut saves a second map lookup for the common shortcuts.
	multiple [][]filterlist.StorageID
}

// shortcutsInARuleEst is the estimate for the number of shortcuts in a rule
// based on an analysis of the AdGuard DNS filtering-rule list.
const shortcutsInARuleEst = 16

// NewShortcutIndex creates a new instance of *ShortcutIndex.
func NewShortcutIndex() (idx *ShortcutIndex) {
	return &ShortcutIndex{
		shortcutsPool: syncutil.NewSlicePool[shortcut](shortcutsInARuleEst),
		rules:         map[shortcut]filterlist.StorageID{},
	}
}

// numRules returns the number of rules with the shortcut sc.
func (idx *ShortcutIndex) numRules(sc shortcut) (n int) {
	id, ok := idx.rules[sc]
	if !ok {
		return 0
	} else if i, isMultiple := multipleIdx(id); isMultiple {
		return len(idx.multiple[i])
	}

	return 1
}

// set sets the rules with the shortcut sc, which has no rules yet, to ids.  ids
// must not be empty and must only contain the IDs of rules.
func (idx *ShortcutIndex) set(sc shortcut, ids []filterlist.StorageID) {
	if len(ids) == 1 {
		idx.rules[sc] = ids[0]
	} else {
		idx.setMultiple(sc, ids)
	}
}

// setMultiple sets the rules with the shortcut sc, which has no rules in
// multiple yet, to ids.
func (idx *ShortcutIndex) setMultiple(sc shortcut, ids []filterlist.StorageID) {
	idx.rules[sc] = multipleID(len(idx.multiple))
	idx.multiple = append(idx.multiple, ids)
}

// add adds the rule with id to the rules with the shortcut sc.
func (idx *ShortcutIndex) add(sc shortcut, id filterlist.StorageID) {
	prev, ok := idx.rules[sc]
	if !ok {
		idx.rules[sc] = id
	} else if i, isMultiple := multipleIdx(prev); isMultiple {
		idx.multiple[i] = append(idx.multiple[i], id)
	} else {
		idx.setMultiple(sc, []filterlist.StorageID{prev, id})
	}
}

// Add adds r to the index if r is eligible.  r must not be nil.  IDs with a
// negative rule index aren't the IDs of rules and aren't added.
func (idx *ShortcutIndex) Add(r *rules.NetworkRule, id filterlist.StorageID) (ok bool) {
	if id.RuleIdx() < 0 {
		return false
	}

	shortcutsPtr := idx.shortcutsPool.Get()
	defer idx.shortcutsPool.Put(shortcutsPtr)

	*shortcutsPtr = appendRuleShortcuts((*shortcutsPtr)[:0], r)
	if len(*shortcutsPtr) == 0 {
		return false
	}

	var minSC shortcut
	minLen := math.MaxInt
	for _, sc := range *shortcutsPtr {
		n := idx.numRules(sc)
		if n == 0 {
			minSC = sc

			break
		}

		if n < minLen {
			minLen = n
			minSC = sc
		}
	}

	idx.add(minSC, id)

	return true
}

// appendRuleShortcuts appends shortcuts to orig and returns them.  r must not
// be nil.
func appendRuleShortcuts(orig []shortcut, r *rules.NetworkRule) (res []shortcut) {
	res = orig

	if len(r.Shortcut) < shortcutLength {
		return res
	}

	if isAnyURLShortcut(r) {
		return res
	}

	for i := range len(r.Shortcut) - shortcutLength + 1 {
		res = append(res, newShortcut(r.Shortcut[i:]))
	}

	return res
}

// isAnyURLShortcut checks if the rule potentially matches too many URLs.  It is
// better use another type of index for these kinds of rules.
//
// TODO(a.garipov):  Inspect and optimize.
func isAnyURLShortcut(r *rules.NetworkRule) (ok bool) {
	switch scLen := len(r.Shortcut); {
	case
		scLen < len("ws://")+1 && strings.HasPrefix(r.Shortcut, "ws:"),
		scLen < len("wss://")+1 && strings.HasPrefix(r.Shortcut, "wss:"),
		scLen < len("|wss://")+1 && strings.HasPrefix(r.Shortcut, "|ws"),
		scLen < len("https://")+1 && strings.HasPrefix(r.Shortcut, "http"),
		scLen < len("|https://")+1 && strings.HasPrefix(r.Shortcut, "|http"):
		return true
	default:
		return false
	}
}

// type check
var _ encoding.BinaryAppender = (*ShortcutIndex)(nil)

// AppendBinary implements the [encoding.BinaryAppender] interface for
// *ShortcutIndex.  The only guarantee with regards to the backwards
// compatibility is the following: when the result of AppendBinary is fed into
// [ShortcutIndex.UnmarshalBinary] of an empty or reset *ShortcutIndex, the
// results of [ShortcutIndex.AppendMatching] of this new table are the same as
// those of the original one; all of this being within one version of the
// module.
func (idx *ShortcutIndex) AppendBinary(orig []byte) (res []byte, err error) {
	// Pseudo-JSON of the CBOR output:
	//
	//	{
	//	  "domai": [
	//	    [ 1, 0 ],
	//	    [ 1, 1 ],
	//	    // …
	//	  ],
	//	  "omain": [
	//	    [ 1, 1 ],
	//	    [ 1, 2 ],
	//	    // …
	//	  ],
	//	  // …
	//	}
	//

	res = orig

	enc := ufcbor.NewEncoder()

	var scBuf [shortcutLength]byte
	res = enc.EncodeMapStart(res, uint64(len(idx.rules)))
	for _, sc := range slices.Sorted(maps.Keys(idx.rules)) {
		res = enc.EncodeBytes(res, sc.appendBytes(scBuf[:0]))

		ids := idx.appendRules(nil, sc)
		res = enc.EncodeArrayStart(res, uint64(len(ids)))
		for i, id := range ids {
			res, err = id.AppendBinary(res)
			if err != nil {
				return res, fmt.Errorf(
					"shortcut %q: encoding id at index %d: %w",
					sc.appendBytes(nil),
					i,
					err,
				)
			}
		}
	}

	return res, nil
}

// appendRules appends the IDs of the rules with the shortcut sc to orig and
// returns it.
func (idx *ShortcutIndex) appendRules(
	orig []filterlist.StorageID,
	sc shortcut,
) (res []filterlist.StorageID) {
	res = orig

	id, ok := idx.rules[sc]
	if !ok {
		return res
	} else if i, isMultiple := multipleIdx(id); isMultiple {
		return append(res, idx.multiple[i]...)
	}

	return append(res, id)
}

// AppendMatching appends the IDs of the rules matching r to orig and returns
// it.  r must not be nil.
func (idx *ShortcutIndex) AppendMatching(
	orig []filterlist.StorageID,
	r *rules.Request,
) (res []filterlist.StorageID) {
	res = orig

	l := len(r.URLLowerCase)
	if l < shortcutLength {
		return res
	}

	// Each window shares all but one byte with the previous one, so shift the
	// next byte in rather than reading the whole window again.
	sc := newShortcut(r.URLLowerCase)
	res = idx.appendRules(res, sc)
	for i := shortcutLength; i < l; i++ {
		sc = (sc<<8 | shortcut(r.URLLowerCase[i])) & shortcutMask
		res = idx.appendRules(res, sc)
	}

	return res
}

// Reset prepares idx for reuse.
func (idx *ShortcutIndex) Reset() {
	clear(idx.rules)
	clear(idx.multiple)
	idx.multiple = idx.multiple[:0]
}

// type check
var _ encoding.BinaryUnmarshaler = (*ShortcutIndex)(nil)

// UnmarshalBinary implements the [encoding.BinaryUnmarshaler] interface for
// *ShortcutIndex.  b should be data that has been encoded by
// [ShortcutIndex.AppendBinary].
func (idx *ShortcutIndex) UnmarshalBinary(b []byte) (err error) {
	_, err = idx.UnmarshalBinaryRest(b)

	return err
}

// type check
var _ ufencoding.BinaryUnmarshalerRest = (*ShortcutIndex)(nil)

// UnmarshalBinaryRest implements the [ufencoding.BinaryUnmarshalerRest]
// interface for *ShortcutIndex.  b should be data that has been encoded by
// [ShortcutIndex.AppendBinary].  If it returns an error, idx is empty.
func (idx *ShortcutIndex) UnmarshalBinaryRest(b []byte) (rest []byte, err error) {
	defer func() {
		if err != nil {
			// Don't leave the shortcuts decoded before the error.
			idx.Reset()
		}
	}()

	rest = b

	dec := ufcbor.NewDecoder()

	l, rest := dec.DecodeMapStart(rest)

	var keyBuffer []byte
	// Don't trust l for the size, since every entry takes more than one byte.
	idx.rules = make(map[shortcut]filterlist.StorageID, min(l, uint64(len(rest))))
	idx.multiple = nil
	for range l {
		var sc shortcut
		sc, keyBuffer, rest, err = decodeShortcut(&dec, keyBuffer, rest)
		if err != nil {
			return b, fmt.Errorf("decoding shortcut: %w", err)
		} else if _, ok := idx.rules[sc]; ok {
			return b, fmt.Errorf("decoding shortcut %q: duplicate shortcut", keyBuffer)
		}

		var ids []filterlist.StorageID
		ids, rest, err = decodeIDs(&dec, rest)
		if err != nil {
			return b, fmt.Errorf("decoding shortcut %q: %w", keyBuffer, err)
		}

		idx.set(sc, ids)
	}

	err = dec.Err()
	if err != nil {
		return b, err
	}

	return rest, nil
}

// decodeShortcut decodes a shortcut from b, using buf for its bytes.  key is
// buf with the bytes of the shortcut.  dec must not be nil.
func decodeShortcut(
	dec *ufcbor.Decoder,
	buf []byte,
	b []byte,
) (sc shortcut, key, rest []byte, err error) {
	key, rest = dec.AppendBytes(buf[:0], b)
	err = dec.Err()
	if err != nil {
		return 0, key, b, err
	} else if len(key) != shortcutLength {
		return 0, key, b, fmt.Errorf("%q: bad length %d", key, len(key))
	}

	return newShortcut(key), key, rest, nil
}

// decodeIDs decodes a non-empty array of rule IDs from b.  dec must not be nil.
func decodeIDs(
	dec *ufcbor.Decoder,
	b []byte,
) (ids []filterlist.StorageID, rest []byte, err error) {
	n, rest := dec.DecodeArrayStart(b)
	err = dec.Err()
	if err != nil {
		return nil, b, fmt.Errorf("decoding ids: %w", err)
	} else if n == 0 {
		return nil, b, errors.Error("no rule ids")
	}

	// Don't trust n for the capacity, since every encoded ID takes at least one
	// byte.
	ids = make([]filterlist.StorageID, 0, min(n, uint64(len(rest))))
	for i := range n {
		var id filterlist.StorageID
		rest, err = id.UnmarshalBinaryRest(rest)
		if err != nil {
			return nil, b, fmt.Errorf("id at index %d: %w", i, err)
		}

		ids = append(ids, id)
	}

	return ids, rest, nil
}
