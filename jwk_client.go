package auth0

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"golang.org/x/sync/singleflight"
)

var (
	ErrInvalidContentType = errors.New("should have a JSON content type for JWKS endpoint")
	ErrInvalidAlgorithm   = errors.New("algorithm is invalid")
)

type JWKClientOptions struct {
	URI    string
	Client *http.Client
}

type JWKS struct {
	Keys []jose.JSONWebKey `json:"keys"`
}

type JWKClient struct {
	keyCacher KeyCacher
	// mu guards keyCacher and the cooldown in misses. It is never held while downloading
	// the keys.
	mu        sync.Mutex
	options   JWKClientOptions
	extractor RequestTokenExtractor
	// misses is a pointer so that JWKClient stays comparable.
	misses *missState
}

// missState holds what GetKey needs for the keys missing from the cache.
type missState struct {
	downloads singleflight.Group
	// started counts the downloads started, so a lookup knows whether the download it
	// joined started before it.
	started  atomic.Uint64
	cooldown time.Duration
	// cooldownKeys is the last set downloaded, only read: the one that started the cooldown,
	// or a later one downloaded during it. It is empty if that download failed.
	cooldownKeys  []jose.JSONWebKey
	cooldownUntil time.Time
	now           func() time.Time
}

// NewJWKClient creates a new JWKClient instance from the
// provided options.
func NewJWKClient(options JWKClientOptions, extractor RequestTokenExtractor) *JWKClient {
	return NewJWKClientWithCache(options, extractor, nil)
}

// NewJWKClientWithCache creates a new JWKClient instance from the
// provided options and a custom keycacher interface.
// Passing nil to keyCacher will create a persistent key cacher
func NewJWKClientWithCache(options JWKClientOptions, extractor RequestTokenExtractor, keyCacher KeyCacher) *JWKClient {
	return NewJWKClientWithCacheAndCooldown(options, extractor, keyCacher, 0)
}

// NewJWKClientWithCacheAndCooldown is like NewJWKClientWithCache, with a cooldown for the
// failed lookups: after a lookup fails because the key is not in the downloaded set or the
// download fails, the keys missing from the cache are looked up in the last downloaded set,
// instead of downloading it again, for failedKeyCooldown. Zero disables it, so every lookup
// of a key missing from the cache downloads the set. During the cooldown, the set is looked
// up with KeyFinder.Find if keyCacher implements it, so the set does not renew the cached
// keys, and added with Add otherwise.
func NewJWKClientWithCacheAndCooldown(options JWKClientOptions, extractor RequestTokenExtractor, keyCacher KeyCacher, failedKeyCooldown time.Duration) *JWKClient {
	if extractor == nil {
		extractor = RequestTokenExtractorFunc(FromHeader)
	}
	if keyCacher == nil {
		keyCacher = newMemoryPersistentKeyCacher()
	}
	if options.Client == nil {
		options.Client = http.DefaultClient
	}

	return &JWKClient{
		keyCacher: keyCacher,
		options:   options,
		extractor: extractor,
		misses:    &missState{cooldown: failedKeyCooldown, now: time.Now},
	}
}

// GetKey returns the key associated with the provided ID. Keys missing from the cache are
// downloaded without holding the lock that guards the cache, so lookups of cached keys never
// wait for a download, and concurrent lookups share a single download. A lookup that joins
// a download started before it downloads the set again if that download failed or the key
// is not there, so it does not miss a key published meanwhile or a provider that came back.
// See NewJWKClientWithCacheAndCooldown for the lookups that fail.
func (j *JWKClient) GetKey(ID string) (jose.JSONWebKey, error) {
	if key, resolved, err := j.lookUpWithoutDownload(ID); resolved {
		return key, err
	}
	before := j.misses.started.Load()
	keys, n, err := j.download()
	if n <= before {
		// the download started before this lookup, so it may miss the keys published
		// since then, or have failed before the provider came back: download the set
		// again if it failed or the key is not there
		if err == nil {
			if key, found := j.lookUpWithoutCooldown(ID, keys); found {
				return key, nil
			}
		}
		keys, _, err = j.download()
	}
	return j.lookUpDownloaded(ID, keys, err)
}

// lookUpWithoutCooldown returns the key with the given ID from the downloaded keys, adding
// them to the cache, without starting the cooldown when it is not there. It takes mu, so it
// must be called without holding it.
func (j *JWKClient) lookUpWithoutCooldown(ID string, keys []jose.JSONWebKey) (jose.JSONWebKey, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	key, err := lookUp(ID, copyKeys(keys), j.keyCacher.Add)
	return key, err == nil
}

// lookUpWithoutDownload returns the key with the given ID from the cache or, during the
// cooldown, from the set downloaded when it started. resolved is true when the lookup was
// answered without downloading, with the key or with an error; it is false when the key is
// not in the cache and there is no cooldown, so the set must be downloaded. It takes mu, so
// it must be called without holding it.
func (j *JWKClient) lookUpWithoutDownload(ID string) (key jose.JSONWebKey, resolved bool, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if cached, cacheErr := j.keyCacher.Get(ID); cacheErr == nil {
		return *cached, true, nil
	}
	if !j.misses.now().Before(j.misses.cooldownUntil) {
		return jose.JSONWebKey{}, false, nil
	}
	if len(j.misses.cooldownKeys) == 0 {
		return jose.JSONWebKey{}, true, ErrNoKeyFound
	}
	if finder, ok := j.keyCacher.(KeyFinder); ok {
		key, err = lookUp(ID, j.misses.cooldownKeys, finder.Find)
		return key, true, err
	}
	key, err = lookUp(ID, copyKeys(j.misses.cooldownKeys), j.keyCacher.Add)
	return key, true, err
}

// lookUpDownloaded returns the key with the given ID from the result of the download,
// adding the keys to the cache, and starts the cooldown if the lookup fails. It takes mu, so
// it must be called without holding it.
func (j *JWKClient) lookUpDownloaded(ID string, keys []jose.JSONWebKey, err error) (jose.JSONWebKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if err != nil {
		j.startCooldown(nil)
		return jose.JSONWebKey{}, err
	}
	key, err := lookUp(ID, copyKeys(keys), j.keyCacher.Add)
	if err != nil {
		j.startCooldown(keys)
		return key, err
	}
	// a set downloaded during the cooldown, ie: by a lookup that joined the failed download,
	// is the one the rest of the cooldown looks up
	j.misses.cooldownKeys = keys
	return key, nil
}

// lookUp returns the key with the given ID that pick (the Add or Find of the cacher) returns
// from keys. It must be called holding mu.
func lookUp(ID string, keys []jose.JSONWebKey, pick func(string, []jose.JSONWebKey) (*jose.JSONWebKey, error)) (jose.JSONWebKey, error) {
	key, err := pick(ID, keys)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	if key == nil {
		return jose.JSONWebKey{}, ErrNoKeyFound
	}
	return *key, nil
}

// copyKeys returns a copy of keys for KeyCacher.Add: the downloaded keys are shared with the
// other lookups, and Add may modify them.
func copyKeys(keys []jose.JSONWebKey) []jose.JSONWebKey {
	return append([]jose.JSONWebKey(nil), keys...)
}

// startCooldown makes the lookups of keys missing from the cache use keys, instead of
// downloading the set, for the configured cooldown. It must be called holding mu.
func (j *JWKClient) startCooldown(keys []jose.JSONWebKey) {
	if j.misses.cooldown <= 0 {
		return
	}
	j.misses.cooldownKeys = keys
	j.misses.cooldownUntil = j.misses.now().Add(j.misses.cooldown)
}

// download returns the keys of the JWK set, sharing a single download among the
// concurrent callers, and the number of the download, counted in the order they started.
// The returned slice is shared, so it must not be modified.
func (j *JWKClient) download() ([]jose.JSONWebKey, uint64, error) {
	v, _, _ := j.misses.downloads.Do(j.options.URI, func() (interface{}, error) {
		n := j.misses.started.Add(1)
		keys, err := j.downloadKeys()
		return downloadResult{keys: keys, n: n, err: err}, nil
	})
	r, _ := v.(downloadResult) // the function above always returns this type
	return r.keys, r.n, r.err
}

// downloadResult is the result of a download and its number.
type downloadResult struct {
	keys []jose.JSONWebKey
	n    uint64
	err  error
}

func (j *JWKClient) downloadKeys() ([]jose.JSONWebKey, error) {
	req, err := http.NewRequest("GET", j.options.URI, new(bytes.Buffer))
	if err != nil {
		return []jose.JSONWebKey{}, err
	}
	resp, err := j.options.Client.Do(req)

	if err != nil {
		return []jose.JSONWebKey{}, err
	}
	defer resp.Body.Close()

	// check for valid content-types: https://datatracker.ietf.org/doc/html/rfc7517#section-8.5.1
	// it could als be `application/jwk+json` for a single `jose.JSONWebToken`, but we expect
	// to have a set.

	// TODO: we could completely skip this test, and rely on the
	// json decoder below, that would fail on invalid JSON
	validContentTypes := []string{
		"application/json",
		"application/jwk-set+json",
	}
	contentH := resp.Header.Get("Content-Type")
	err = ErrInvalidContentType
	for _, vct := range validContentTypes {
		if strings.HasPrefix(contentH, vct) {
			err = nil
			break
		}
	}
	if err != nil {
		return []jose.JSONWebKey{}, ErrInvalidContentType
	}

	var jwks = JWKS{}
	err = json.NewDecoder(resp.Body).Decode(&jwks)

	if err != nil {
		return []jose.JSONWebKey{}, err
	}

	if len(jwks.Keys) < 1 {
		return []jose.JSONWebKey{}, ErrNoKeyFound
	}

	return jwks.Keys, nil
}

// GetSecret implements the GetSecret method of the SecretProvider interface.
func (j *JWKClient) GetSecret(r *http.Request) (interface{}, error) {
	token, err := j.extractor.Extract(r)
	if err != nil {
		return nil, err
	}

	if len(token.Headers) < 1 {
		return nil, ErrNoJWTHeaders
	}

	header := token.Headers[0]

	return j.GetKey(header.KeyID)
}
