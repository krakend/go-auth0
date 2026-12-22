package auth0

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/assert"
)

type mockKeyCacher struct {
	getError error
	addError error
	keyID    string
}

func newMockKeyCacher(getError error, addError error, keyID string) *mockKeyCacher {
	return &mockKeyCacher{
		getError,
		addError,
		keyID,
	}
}

func (mockKC *mockKeyCacher) Get(keyID string) (*jose.JSONWebKey, error) {
	if mockKC.getError == nil {
		mockKey := jose.JSONWebKey{Use: "testGet"}
		mockKey.KeyID = mockKC.keyID
		return &mockKey, nil
	}
	return nil, ErrNoKeyFound
}

func (mockKC *mockKeyCacher) Add(keyID string, webKeys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	if mockKC.addError == nil {
		mockKey := jose.JSONWebKey{Use: "testAdd"}
		mockKey.KeyID = mockKC.keyID
		return &mockKey, nil
	}
	return nil, ErrNoKeyFound
}

func TestJWKDownloadKeySuccess(t *testing.T) {
	allowedContentTypes := []string{
		"application/json",
		"application/jwk-set+json",
	}

	for _, ct := range allowedContentTypes {
		opts, tokenRS256, tokenES384, err := genNewTestServer(true, ct)
		if err != nil {
			t.Error(err)
			t.FailNow()
		}
		client := NewJWKClient(opts, nil)

		keys, err := client.downloadKeys()
		if err != nil || len(keys) < 1 {
			t.Errorf("The keys should have been correctly received: %v", err)
			t.FailNow()
		}

		for _, token := range []string{tokenRS256, tokenES384} {
			req, _ := http.NewRequest("", "http://localhost", nil)
			headerValue := fmt.Sprintf("Bearer %s", token)
			req.Header.Add("Authorization", headerValue)

			_, err = client.GetSecret(req)
			if err != nil {
				t.Error("Should be considered as valid, but failed with error: " + err.Error())
			}
		}
	}
}

func TestJWKDownloadKeyBadRequest(t *testing.T) {
	opts := JWKClientOptions{URI: "\t.://"}
	client := NewJWKClient(opts, nil)

	keys, err := client.downloadKeys()
	assert.Error(t, err)
	assert.Empty(t, keys)
}

func TestJWKDownloadKeyFailed(t *testing.T) {
	opts := JWKClientOptions{URI: "invalidURI"}
	client := NewJWKClient(opts, nil)

	keys, err := client.downloadKeys()
	assert.Error(t, err)
	assert.Empty(t, keys)
}

func TestJWKDownloadKeyNoKeys(t *testing.T) {
	opts, _, tokenES384, err := genNewTestServer(false, "")
	client := NewJWKClient(opts, nil)

	req, _ := http.NewRequest("", "http://localhost", nil)
	headerValue := fmt.Sprintf("Bearer %s", tokenES384)
	req.Header.Add("Authorization", headerValue)

	_, err = client.GetSecret(req)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no Keys has been found")
}

func TestJWKDownloadKeyNotFound(t *testing.T) {
	opts, _, _, err := genNewTestServer(true, "")
	if err != nil {
		t.Error(err)
		t.FailNow()
	}
	client := NewJWKClient(opts, nil)

	invalidToken := getTestTokenWithKid(defaultAudience, defaultIssuer, time.Now().Add(24*time.Hour), jose.ES384, genECDSAJWK(jose.ES384, "keyES385"), "keyES385")

	req, _ := http.NewRequest("", "http://localhost", nil)
	headerValue := fmt.Sprintf("Bearer %s", invalidToken)
	req.Header.Add("Authorization", headerValue)

	_, err = client.GetSecret(req)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no Keys has been found")
}

func TestJWKDownloadKeyInvalid(t *testing.T) {

	// Invalid content
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Invalid Data")
	}))

	opts := JWKClientOptions{URI: ts.URL}
	client := NewJWKClient(opts, nil)

	_, err := client.downloadKeys()
	if err != ErrInvalidContentType {
		t.Errorf("An ErrInvalidContentType should be returned in case of invalid Content-Type Header.")
	}

	// Invalid Payload
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintln(w, "Invalid Data")
	}))

	opts = JWKClientOptions{URI: ts.URL}
	client = NewJWKClient(opts, nil)

	_, err = client.downloadKeys()
	if err == nil {
		t.Errorf("An non JSON payload should return an error.")
	}
}

func TestGetKeyOfJWKClient(t *testing.T) {
	opts, _, _, err := genNewTestServer(true, "")
	if err != nil {
		t.Error(err)
		t.FailNow()
	}

	tests := []struct {
		name             string
		mkc              *mockKeyCacher
		expectedErrorMsg string
	}{
		{
			name: "pass - custom cacher get key",
			mkc: newMockKeyCacher(
				nil,
				nil,
				"key1",
			),
			expectedErrorMsg: "",
		},
		{
			name: "pass - custom cacher add key",
			mkc: newMockKeyCacher(
				errors.New("Key not in cache"),
				nil,
				"key1",
			),
			expectedErrorMsg: "",
		},
		{
			name: "fail - custom cacher add invalid key",
			mkc: newMockKeyCacher(
				errors.New("Key not in cache"),
				ErrNoKeyFound,
				"key1",
			),
			expectedErrorMsg: "no Keys has been found",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := NewJWKClientWithCache(opts, nil, test.mkc)
			_, err := client.GetKey("key1")
			if test.expectedErrorMsg != "" {
				if err == nil {
					t.Error("Validation should have failed with error with substring: " + test.expectedErrorMsg)
				} else if !strings.Contains(err.Error(), test.expectedErrorMsg) {
					t.Error("Validation should have failed with error with substring: " + test.expectedErrorMsg + ", but got: " + err.Error())
				}
			} else {
				if err != nil {
					t.Error("Validation should not have failed with error, but got: " + err.Error())
				}
			}
		})
	}
}

func TestCreateJWKClientCustomCacher(t *testing.T) {
	opts, _, _, err := genNewTestServer(true, "")
	if err != nil {
		t.Error(err)
		t.FailNow()
	}

	tests := []struct {
		name      string
		keyCacher KeyCacher
	}{
		{
			name:      "pass- no key cacher",
			keyCacher: nil,
		},
		{
			name:      "pass- custome key cacher",
			keyCacher: NewMemoryKeyCacher(time.Duration(100), 5),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := NewJWKClientWithCache(opts, nil, test.keyCacher)
			assert.NotEmpty(t, client.keyCacher)
		})
	}
}

func TestGetSecret(t *testing.T) {
	opts, tokenRS256, _, err := genNewTestServer(true, "")
	if err != nil {
		t.Error(err)
		t.FailNow()
	}
	client := NewJWKClient(opts, nil)

	testGetSecret(t, client, tokenRS256)
}

func TestJWKClient_customClient(t *testing.T) {
	opts, tokenRS256, _, err := genNewTestServer(true, "")
	if err != nil {
		t.Error(err)
		t.FailNow()
	}

	var counter uint64
	opts.Client = &http.Client{
		Transport: &mockRoundTripper{
			ops: &counter,
			rt:  http.DefaultTransport,
		},
	}
	client := NewJWKClient(opts, nil)

	testGetSecret(t, client, tokenRS256)

	if counter != 1 {
		t.Errorf("unexpected number of calls to the injected client: want 1, have %d", counter)
	}
}

func testGetSecret(t *testing.T, client *JWKClient, tokenRS256 string) {
	tests := []struct {
		name        string
		token       string
		expectError bool
	}{
		{
			name:        "pass",
			token:       tokenRS256,
			expectError: false,
		},
		{
			name:        "fail - invalid token",
			token:       "invalid.token",
			expectError: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, _ := http.NewRequest("", "http://localhost", nil)
			headerValue := fmt.Sprintf("Bearer %s", test.token)
			req.Header.Add("Authorization", headerValue)

			key, err := client.GetSecret(req)
			if test.expectError {
				assert.Error(t, err)
				assert.Nil(t, key)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, key)
			}
		})
	}
}

type mockRoundTripper struct {
	ops *uint64
	rt  http.RoundTripper
}

func (m *mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	atomic.AddUint64(m.ops, 1)
	return m.rt.RoundTrip(req)
}

// jwksTestServer serves the given keys and counts the downloads. While blocked is set,
// each request signals entered and waits until unblock is called, and then fails if failing
// was set when it arrived, or serves the keys published when it arrived otherwise.
type jwksTestServer struct {
	*httptest.Server
	body        atomic.Pointer[[]byte]
	downloads   atomic.Int32
	blocked     atomic.Bool
	failing     atomic.Bool
	entered     chan struct{}
	release     chan struct{}
	releaseOnce sync.Once
}

// unblock lets the blocked requests, and every request after them, complete.
func (s *jwksTestServer) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

// publish makes the server serve keys from the next request on.
func (s *jwksTestServer) publish(t *testing.T, keys ...jose.JSONWebKey) {
	t.Helper()
	body, err := json.Marshal(JWKS{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	s.body.Store(&body)
}

func newJWKSTestServer(t *testing.T, keys ...jose.JSONWebKey) *jwksTestServer {
	t.Helper()
	s := &jwksTestServer{
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
	s.publish(t, keys...)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.downloads.Add(1)
		body, failing := *s.body.Load(), s.failing.Load()
		if s.blocked.Load() {
			select {
			case s.entered <- struct{}{}:
			default:
			}
			<-s.release
		}
		if failing {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	t.Cleanup(func() {
		s.unblock()
		s.Close()
	})
	return s
}

func TestJWKClient_GetKey_cachedKeyDoesNotWaitForDownload(t *testing.T) {
	cached := genRSASSAJWK(jose.RS256, "cached")
	ts := newJWKSTestServer(t, cached.Public())
	client := NewJWKClient(JWKClientOptions{URI: ts.URL}, nil)

	if _, err := getKey(t, client, "cached"); err != nil {
		t.Fatalf("warming up the cache: %s", err)
	}

	ts.blocked.Store(true)
	go client.GetKey("unknown") // fails once released: only the wait matters here
	<-ts.entered

	done := make(chan error, 1)
	go func() {
		_, err := client.GetKey("cached")
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("unexpected error: %s", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the lookup of a cached key waited for the download of an unknown key")
	}
}

func TestJWKClient_GetKey_concurrentLookupsShareDownload(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	ts.blocked.Store(true)
	client := NewJWKClient(JWKClientOptions{URI: ts.URL}, nil)

	results := make(chan error, 2)
	go func() {
		_, err := client.GetKey("unknown-1")
		results <- err
	}()
	<-ts.entered // the first download is in flight

	go func() {
		_, err := client.GetKey("unknown-2")
		results <- err
	}()
	select {
	case <-ts.entered:
		t.Error("a concurrent lookup started a second download")
	case <-time.After(200 * time.Millisecond):
	}

	ts.unblock()
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if err != ErrNoKeyFound {
				t.Errorf("lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
			}
		case <-time.After(deadlockTimeout):
			t.Fatalf("lookup #%d did not return within %s: mu is probably never released", i, deadlockTimeout)
		}
	}
}

func TestJWKClient_GetKey_keyPublishedDuringJoinedDownload(t *testing.T) {
	for _, cooldown := range []time.Duration{0, 10 * time.Second} {
		t.Run(fmt.Sprintf("cooldown %s", cooldown), func(t *testing.T) {
			present := genRSASSAJWK(jose.RS256, "present")
			published := genRSASSAJWK(jose.RS256, "published")
			ts := newJWKSTestServer(t, present.Public())
			ts.blocked.Store(true)
			client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, nil, cooldown)

			go client.GetKey("unknown") // fails once released: only its download matters here
			<-ts.entered                // the download serves the set without the new key

			ts.publish(t, present.Public(), published.Public())
			result := make(chan error, 1)
			go func() {
				_, err := client.GetKey("published")
				result <- err
			}()
			select {
			case <-ts.entered:
				t.Fatal("the lookup did not join the download in flight")
			case <-time.After(200 * time.Millisecond):
			}

			ts.unblock()
			select {
			case err := <-result:
				if err != nil {
					t.Errorf("key published during the download: unexpected error: %s", err)
				}
			case <-time.After(deadlockTimeout):
				t.Fatalf("the lookup did not return within %s", deadlockTimeout)
			}
			if have := ts.downloads.Load(); have != 2 {
				t.Errorf("have %d downloads, want 2", have)
			}
			if _, err := getKey(t, client, "published"); err != nil {
				t.Errorf("next lookup: unexpected error: %s", err)
			}
		})
	}
}

func TestJWKClient_GetKey_keyInJoinedDownloadNotRepeated(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	ts.blocked.Store(true)
	client := NewJWKClient(JWKClientOptions{URI: ts.URL}, nil)

	go client.GetKey("unknown") // fails once released: only its download matters here
	<-ts.entered

	result := make(chan error, 1)
	go func() {
		_, err := client.GetKey("present")
		result <- err
	}()
	select {
	case <-ts.entered:
		t.Fatal("the lookup did not join the download in flight")
	case <-time.After(200 * time.Millisecond):
	}

	ts.unblock()
	select {
	case err := <-result:
		if err != nil {
			t.Errorf("key in the joined download: unexpected error: %s", err)
		}
	case <-time.After(deadlockTimeout):
		t.Fatalf("the lookup did not return within %s", deadlockTimeout)
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("have %d downloads, want 1", have)
	}
}

func TestJWKClient_GetKey_failedJoinedDownloadRepeated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		recovered bool
		want      error
	}{
		{name: "provider back during the download", recovered: true},
		{name: "provider still down", want: ErrInvalidContentType},
	} {
		for _, cooldown := range []time.Duration{0, 10 * time.Second} {
			t.Run(fmt.Sprintf("%s, cooldown %s", tc.name, cooldown), func(t *testing.T) {
				present := genRSASSAJWK(jose.RS256, "present")
				ts := newJWKSTestServer(t, present.Public())
				ts.failing.Store(true)
				ts.blocked.Store(true)
				client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, nil, cooldown)

				go client.GetKey("unknown") // fails once released: only its download matters here
				<-ts.entered                // the download fails, as the provider was down when it arrived

				result := make(chan error, 1)
				go func() {
					_, err := client.GetKey("present")
					result <- err
				}()
				select {
				case <-ts.entered:
					t.Fatal("the lookup did not join the download in flight")
				case <-time.After(200 * time.Millisecond):
				}

				ts.failing.Store(!tc.recovered)
				ts.unblock()
				select {
				case err := <-result:
					if err != tc.want {
						t.Errorf("have error %v, want %v", err, tc.want)
					}
				case <-time.After(deadlockTimeout):
					t.Fatalf("the lookup did not return within %s", deadlockTimeout)
				}
				if have := ts.downloads.Load(); have != 2 {
					t.Errorf("have %d downloads, want 2", have)
				}
			})
		}
	}
}

func TestJWKClient_GetKey_failedJoinedDownloadRepeatedOnce(t *testing.T) {
	entered, release := make(chan struct{}, 8), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()
	client := NewJWKClient(JWKClientOptions{URI: ts.URL}, nil)

	go client.GetKey("unknown") // fails once released: only its download matters here
	<-entered

	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := client.GetKey("present")
			results <- err
		}()
	}
	time.Sleep(200 * time.Millisecond) // both lookups join the download in flight
	release <- struct{}{}              // the first download fails
	<-entered                          // the repeated one is in flight
	select {
	case <-entered:
		t.Error("the joined lookups did not share the repeated download")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if err != ErrInvalidContentType {
				t.Errorf("lookup #%d: have error %v, want %v", i, err, ErrInvalidContentType)
			}
		case <-time.After(deadlockTimeout):
			t.Fatalf("lookup #%d did not return within %s", i, deadlockTimeout)
		}
	}
}

func TestJWKClient_GetKey_cooldownKeepsRepeatedDownload(t *testing.T) {
	a, b := genRSASSAJWK(jose.RS256, "a"), genRSASSAJWK(jose.RS256, "b")
	body, err := json.Marshal(JWKS{Keys: []jose.JSONWebKey{a.Public(), b.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	var downloads atomic.Int32
	entered, release := make(chan struct{}, 8), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		first := downloads.Add(1) == 1
		entered <- struct{}{}
		<-release
		if first {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
	defer ts.Close()
	// the cacher keeps only the requested keys, so a must come from the cooldown set
	cacher := NewMemoryKeyCacher(time.Minute, 10)
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, cacher, 10*time.Second)

	resultA := make(chan error, 1)
	go func() {
		_, err := client.GetKey("a")
		resultA <- err
	}()
	<-entered
	resultB := make(chan error, 1)
	go func() {
		_, err := client.GetKey("b")
		resultB <- err
	}()
	time.Sleep(200 * time.Millisecond) // b joins the download in flight
	release <- struct{}{}              // the first download fails and starts the cooldown
	select {
	case err := <-resultA:
		if err != ErrInvalidContentType {
			t.Errorf("a: have error %v, want %v", err, ErrInvalidContentType)
		}
	case <-time.After(deadlockTimeout):
		t.Fatalf("a did not return within %s", deadlockTimeout)
	}
	<-entered // the provider is back for the repeated download
	close(release)
	select {
	case err := <-resultB:
		if err != nil {
			t.Errorf("b: unexpected error: %s", err)
		}
	case <-time.After(deadlockTimeout):
		t.Fatalf("b did not return within %s", deadlockTimeout)
	}

	if _, err := getKey(t, client, "a"); err != nil {
		t.Errorf("a during the cooldown: unexpected error: %s", err)
	}
	if have := downloads.Load(); have != 2 {
		t.Errorf("have %d downloads, want 2", have)
	}
}

func TestJWKClient_GetKey_failedKeyCooldown(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())

	now := time.Now()
	client := NewJWKClientWithCacheAndCooldown(
		JWKClientOptions{URI: ts.URL},
		nil,
		NewMemoryKeyCacher(time.Minute, 1),
		10*time.Second,
	)
	client.misses.now = func() time.Time { return now }

	for i, kid := range []string{"unknown-1", "unknown-2", "unknown-3"} {
		if _, err := getKey(t, client, kid); err != ErrNoKeyFound {
			t.Errorf("lookup #%d: have error %v, want %v", i, err, ErrNoKeyFound)
		}
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("unknown keys during the cooldown: have %d downloads, want 1", have)
	}

	// a key published in the last downloaded set is found without downloading it again
	if _, err := getKey(t, client, "present"); err != nil {
		t.Errorf("key in the last downloaded set: unexpected error: %s", err)
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("key in the last downloaded set: have %d downloads, want 1", have)
	}

	now = now.Add(10 * time.Second)
	if _, err := getKey(t, client, "unknown-4"); err != ErrNoKeyFound {
		t.Errorf("after the cooldown: have error %v, want %v", err, ErrNoKeyFound)
	}
	if have := ts.downloads.Load(); have != 2 {
		t.Errorf("after the cooldown: have %d downloads, want 2", have)
	}
}

func TestJWKClient_GetKey_failedDownloadCooldown(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	ts.failing.Store(true)

	kc := &recordingKeyCacher{}
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, kc, 10*time.Second)

	if _, err := getKey(t, client, "present"); err != ErrInvalidContentType {
		t.Errorf("failed download: have error %v, want %v", err, ErrInvalidContentType)
	}

	ts.failing.Store(false)
	if _, err := getKey(t, client, "present"); err != ErrNoKeyFound {
		t.Errorf("during the cooldown: have error %v, want %v", err, ErrNoKeyFound)
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("during the cooldown: have %d downloads, want 1", have)
	}
	if have := len(kc.addedSets); have != 0 {
		t.Errorf("the cacher got %d key sets after a failed download, want none", have)
	}
}

// TestJWKClient_GetKey_cacherGetsItsOwnKeys checks that a cacher modifying the keys it gets
// does not change the set used by the other lookups.
func TestJWKClient_GetKey_cacherGetsItsOwnKeys(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, clearingKeyCacher{}, 10*time.Second)

	if _, err := getKey(t, client, "unknown"); err != ErrNoKeyFound {
		t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
	}
	if _, err := getKey(t, client, "present"); err != nil {
		t.Errorf("key in the downloaded set: unexpected error: %s", err)
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("have %d downloads, want 1", have)
	}
}

// TestJWKClient_GetKey_cooldownDoesNotRenewCachedKeys checks that the lookups during the
// cooldown do not add the set downloaded when it started to the cache again, which would
// renew keys the provider may have removed since then.
func TestJWKClient_GetKey_cooldownDoesNotRenewCachedKeys(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	kc := NewMemoryKeyCacher(time.Minute, MaxCacheSizeNoCheck)
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, kc, 10*time.Second)

	if _, err := getKey(t, client, "unknown"); err != ErrNoKeyFound {
		t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
	}
	entries := kc.(*memoryKeyCacher).entries
	if _, ok := entries["present"]; !ok {
		t.Fatal("the downloaded key is not in the cache")
	}
	delete(entries, "present")
	for _, id := range []string{"unknown-2", "present"} {
		getKey(t, client, id)
	}
	if _, ok := entries["present"]; ok {
		t.Error("the lookups during the cooldown added the key to the cache")
	}
	if have := ts.downloads.Load(); have != 1 {
		t.Errorf("have %d downloads, want 1", have)
	}
}

func TestJWKClient_GetKey_cooldownWithKeyFinder(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	kc := &findingKeyCacher{}
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, kc, 10*time.Second)

	if _, err := getKey(t, client, "unknown"); err != ErrNoKeyFound {
		t.Errorf("unknown key: have error %v, want %v", err, ErrNoKeyFound)
	}
	if _, err := getKey(t, client, "unknown-2"); err != ErrNoKeyFound {
		t.Errorf("unknown key during the cooldown: have error %v, want %v", err, ErrNoKeyFound)
	}
	key, err := getKey(t, client, "present")
	if err != nil {
		t.Fatalf("key in the downloaded set: unexpected error: %s", err)
	}
	if key.KeyID != "present" {
		t.Errorf("have key %q, want %q", key.KeyID, "present")
	}
	if len(kc.addedSets) != 1 || kc.finds != 2 {
		t.Errorf("have %d Add and %d Find calls, want 1 and 2", len(kc.addedSets), kc.finds)
	}
}

// findingKeyCacher is a recordingKeyCacher that also implements KeyFinder.
type findingKeyCacher struct {
	recordingKeyCacher
	finds int
}

func (f *findingKeyCacher) Find(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	f.finds++
	for i := range keys {
		if keys[i].KeyID == keyID {
			return &keys[i], nil
		}
	}
	return nil, ErrNoKeyFound
}

// recordingKeyCacher never caches the keys and records how many keys every Add call gets.
type recordingKeyCacher struct {
	addedSets []int
}

func (*recordingKeyCacher) Get(string) (*jose.JSONWebKey, error) { return nil, ErrNoKeyFound }

func (r *recordingKeyCacher) Add(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	r.addedSets = append(r.addedSets, len(keys))
	for i := range keys {
		if keys[i].KeyID == keyID {
			k := keys[i]
			return &k, nil
		}
	}
	return nil, ErrNoKeyFound
}

// clearingKeyCacher never caches the keys, and clears the keys it gets after looking for
// the requested one.
type clearingKeyCacher struct{}

func (clearingKeyCacher) Get(string) (*jose.JSONWebKey, error) { return nil, ErrNoKeyFound }

func (clearingKeyCacher) Add(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	var found *jose.JSONWebKey
	for i := range keys {
		if keys[i].KeyID == keyID {
			k := keys[i]
			found = &k
		}
		keys[i] = jose.JSONWebKey{}
	}
	if found == nil {
		return nil, ErrNoKeyFound
	}
	return found, nil
}

// JWKClient stays comparable and JWKClientOptions keeps its fields, so code using them as
// map keys or in unkeyed literals keeps compiling.
var (
	_ map[JWKClient]struct{}
	_ = JWKClientOptions{"", nil}
)

func TestJWKClient_GetKey_noCooldown(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	client := NewJWKClientWithCache(JWKClientOptions{URI: ts.URL}, nil, NewMemoryKeyCacher(time.Minute, 1))

	for _, kid := range []string{"unknown-1", "unknown-2", "unknown-3"} {
		getKey(t, client, kid) // every lookup fails: only the downloads matter here
	}
	if have := ts.downloads.Load(); have != 3 {
		t.Errorf("have %d downloads, want 3", have)
	}
}

type nilKeyCacher struct{}

func (nilKeyCacher) Get(string) (*jose.JSONWebKey, error)                    { return nil, ErrNoKeyFound }
func (nilKeyCacher) Add(string, []jose.JSONWebKey) (*jose.JSONWebKey, error) { return nil, nil }

func TestJWKClient_GetKey_nilKeyFromCacher(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	ts := newJWKSTestServer(t, present.Public())
	client := NewJWKClientWithCache(JWKClientOptions{URI: ts.URL}, nil, nilKeyCacher{})

	if _, err := getKey(t, client, "unknown"); err != ErrNoKeyFound {
		t.Errorf("have error %v, want %v", err, ErrNoKeyFound)
	}
}

// deadlockTimeout is how long a lookup may take before the tests consider mu held forever.
const deadlockTimeout = 5 * time.Second

type getKeyResult struct {
	key      jose.JSONWebKey
	err      error
	panicked interface{}
}

// getKeyWithin calls GetKey in another goroutine, recovering its panic, and fails the test
// if it does not return within deadlockTimeout, as happens when mu is never released.
func getKeyWithin(t *testing.T, client *JWKClient, ID string) getKeyResult {
	t.Helper()
	done := make(chan getKeyResult, 1)
	go func() {
		var r getKeyResult
		defer func() {
			r.panicked = recover()
			done <- r
		}()
		r.key, r.err = client.GetKey(ID)
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(deadlockTimeout):
		t.Fatalf("GetKey(%q) did not return within %s: mu is probably never released", ID, deadlockTimeout)
		return getKeyResult{}
	}
}

// getKey calls GetKey with getKeyWithin, failing the test if it panics, so a lock left held
// by an earlier lookup fails the test within deadlockTimeout instead of hanging it.
func getKey(t *testing.T, client *JWKClient, ID string) (jose.JSONWebKey, error) {
	t.Helper()
	r := getKeyWithin(t, client, ID)
	if r.panicked != nil {
		t.Fatalf("GetKey(%q) panicked: %v", ID, r.panicked)
	}
	return r.key, r.err
}

// TestJWKClient_GetKey_panicReleasesLock checks that a panic while looking up a key, in the
// cacher or in the download, does not leave mu held, so the next lookups still complete.
func TestJWKClient_GetKey_panicReleasesLock(t *testing.T) {
	for _, tc := range []struct {
		name     string
		panicOn  string
		cooldown time.Duration
		before   []string // lookups that must fail with ErrNoKeyFound before the panic
	}{
		{name: "in the cacher Get", panicOn: "Get"},
		{name: "in the cacher Add", panicOn: "Add"},
		{name: "in the cacher Find during the cooldown", panicOn: "Find", cooldown: 10 * time.Second, before: []string{"unknown"}},
		{name: "in the download", panicOn: "download"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			present := genRSASSAJWK(jose.RS256, "present")
			ts := newJWKSTestServer(t, present.Public())
			opts := JWKClientOptions{URI: ts.URL}
			if tc.panicOn == "download" {
				opts.Client = &http.Client{Transport: &panickingRoundTripper{}}
			}
			client := NewJWKClientWithCacheAndCooldown(opts, nil, &panickingKeyCacher{panicOn: tc.panicOn}, tc.cooldown)

			for _, id := range tc.before {
				if r := getKeyWithin(t, client, id); r.err != ErrNoKeyFound || r.panicked != nil {
					t.Fatalf("lookup of %q: have error %v and panic %v, want error %v and no panic", id, r.err, r.panicked, ErrNoKeyFound)
				}
			}
			if r := getKeyWithin(t, client, "present"); r.panicked == nil {
				t.Fatalf("have error %v and no panic, want a panic in %s", r.err, tc.panicOn)
			}
			r := getKeyWithin(t, client, "present")
			if r.err != nil || r.panicked != nil {
				t.Fatalf("lookup after the panic: have error %v and panic %v, want neither", r.err, r.panicked)
			}
			if r.key.KeyID != "present" {
				t.Errorf("lookup after the panic: have key %q, want %q", r.key.KeyID, "present")
			}
		})
	}
}

// TestJWKClient_GetKey_concurrentLookupsDoNotDeadlock runs lookups of cached, downloaded and
// unknown keys from several goroutines while downloads fail and cooldowns start and end, and
// checks that all of them complete.
func TestJWKClient_GetKey_concurrentLookupsDoNotDeadlock(t *testing.T) {
	present := genRSASSAJWK(jose.RS256, "present")
	other := genRSASSAJWK(jose.RS256, "other")
	ts := newJWKSTestServer(t, present.Public(), other.Public())
	// a cache of one key, so the lookups keep evicting each other's keys
	client := NewJWKClientWithCacheAndCooldown(JWKClientOptions{URI: ts.URL}, nil, NewMemoryKeyCacher(time.Minute, 1), time.Second)
	var elapsed atomic.Int64
	start := time.Now()
	client.misses.now = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }

	const workers, lookups = 8, 100
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < lookups; i++ {
				switch i % 10 {
				case 0:
					elapsed.Add(int64(time.Second)) // ends the current cooldown
				case 5:
					ts.failing.Store(!ts.failing.Load())
				}
				ids := []string{"present", "other", fmt.Sprintf("unknown-%d-%d", w, i)}
				client.GetKey(ids[i%len(ids)]) // only completing matters here
			}
		}(w)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * deadlockTimeout):
		t.Fatalf("the concurrent lookups did not complete within %s: mu is probably never released", 2*deadlockTimeout)
	}
}

// panickingKeyCacher panics the first time the method named in panicOn is called. Otherwise
// it never caches the keys and picks the requested one from the set it gets. Its methods are
// called holding the client's mu, which guards panicked.
type panickingKeyCacher struct {
	panicOn  string
	panicked bool
}

func (p *panickingKeyCacher) panicOnce(method string) {
	if method == p.panicOn && !p.panicked {
		p.panicked = true
		panic("panickingKeyCacher." + method)
	}
}

func (p *panickingKeyCacher) Get(string) (*jose.JSONWebKey, error) {
	p.panicOnce("Get")
	return nil, ErrNoKeyFound
}

func (p *panickingKeyCacher) Add(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	p.panicOnce("Add")
	return pickKey(keyID, keys)
}

func (p *panickingKeyCacher) Find(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	p.panicOnce("Find")
	return pickKey(keyID, keys)
}

func pickKey(keyID string, keys []jose.JSONWebKey) (*jose.JSONWebKey, error) {
	for i := range keys {
		if keys[i].KeyID == keyID {
			k := keys[i]
			return &k, nil
		}
	}
	return nil, ErrNoKeyFound
}

// panickingRoundTripper panics on its first request and sends the rest with the default
// transport.
type panickingRoundTripper struct {
	panicked atomic.Bool
}

func (p *panickingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if p.panicked.CompareAndSwap(false, true) {
		panic("panickingRoundTripper.RoundTrip")
	}
	return http.DefaultTransport.RoundTrip(req)
}
