package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func workbuddyJSON(data any, code int, status int) []byte {
	b, _ := json.Marshal(map[string]any{"code": code, "data": data})
	return b
}

func setupWorkBuddyTest(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	SetWorkBuddyAccountPath(filepath.Join(dir, "workbuddy", "workbuddy-auth-token.json"))
	SetWorkBuddyOriginForTest(srv.URL)
	SetWorkBuddyTransport(nil)
	SetWorkBuddyLoginTimingForTest(2*time.Second, 20*time.Millisecond)
	ResetWorkBuddyCatalogForTest()
	ResetWorkBuddyCreditsForTest()
	t.Cleanup(func() {
		SetWorkBuddyOriginForTest("")
		SetWorkBuddyLoginTimingForTest(0, 0)
		_ = SignOutWorkBuddy()
		ResetWorkBuddyCatalogForTest()
		ResetWorkBuddyCreditsForTest()
	})
	return srv
}

func writeWorkBuddySession(t *testing.T, sess WorkBuddySession) {
	t.Helper()
	if err := saveWorkBuddySession(sess); err != nil {
		t.Fatal(err)
	}
	clearWorkBuddyAuthCache()
}

func liveSession() WorkBuddySession {
	return WorkBuddySession{
		Type: "oauth", Origin: WorkBuddyOrigin, Access: "ACCESS", Refresh: "REFRESH",
		Expires: time.Now().Add(time.Hour).UnixMilli(), Domain: "www.workbuddy.ai", UserID: "user-1",
	}
}

func TestWorkBuddyLoginPendingThenSuccess(t *testing.T) {
	var tokenPolls, accountPolls atomic.Int32
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" || !strings.Contains(r.Header.Get("User-Agent"), "CLI/unknown WorkBuddy/5.8.4") {
			t.Errorf("missing compatibility user-agent: %q", r.Header.Get("User-Agent"))
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v2/plugin/auth/state":
			if r.URL.Query().Get("platform") != "workbuddy-ai" {
				t.Errorf("platform = %q", r.URL.Query().Get("platform"))
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://www.workbuddy.ai/login?state=s", "state": "s"}, 0, 200))
		case r.URL.Path == "/v2/plugin/auth/token":
			if tokenPolls.Add(1) == 1 {
				_, _ = w.Write(workbuddyJSON(nil, 11217, 200))
				return
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
		case r.URL.Path == "/v2/plugin/login/account":
			if r.Header.Get("Authorization") != "Bearer NEW_ACCESS" {
				t.Errorf("account poll auth = %q", r.Header.Get("Authorization"))
			}
			if accountPolls.Add(1) == 1 {
				_, _ = w.Write(workbuddyJSON(nil, 12151, 200))
				return
			}
			_, _ = w.Write(workbuddyJSON(map[string]any{"uid": "user-1", "enterpriseId": "tenant-1"}, 0, 200))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	var opened string
	sess, err := WorkBuddyLogin(context.Background(), func(u string) error { opened = u; return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Access != "NEW_ACCESS" || sess.UserID != "user-1" || sess.EnterpriseID != "tenant-1" {
		t.Fatalf("session = %+v", sess)
	}
	if opened != "https://www.workbuddy.ai/login?state=s" {
		t.Fatalf("opened %q", opened)
	}
	info, err := os.Stat(WorkBuddyAccountPath())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("token mode %o", info.Mode().Perm())
	}
}

func TestWorkBuddyLoginRejectsUntrustedURL(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://attacker.example/login", "state": "secret"}, 0, 200))
	})
	_, err := WorkBuddyLogin(context.Background(), func(string) error { return nil }, nil)
	if err == nil || !strings.Contains(err.Error(), "untrusted login URL") {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkBuddyLoginCancelAndTimeout(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/plugin/auth/state" {
			_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://www.workbuddy.ai/login", "state": "pending"}, 0, 200))
			return
		}
		_, _ = w.Write(workbuddyJSON(nil, 11217, 200))
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()
	if _, err := WorkBuddyLogin(ctx, func(string) error { return nil }, nil); err == nil {
		t.Fatal("expected cancel")
	}

	SetWorkBuddyLoginTimingForTest(40*time.Millisecond, 10*time.Millisecond)
	if _, err := WorkBuddyLogin(context.Background(), func(string) error { return nil }, nil); err == nil {
		t.Fatal("expected timeout")
	}
}

func TestWorkBuddyRefreshAndAuthHeaders(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v2/plugin/auth/token/refresh" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.Header.Get("X-Refresh-Token") != "REFRESH" || r.Header.Get("X-Auth-Refresh-Source") != "plugin" {
			t.Errorf("refresh headers missing")
		}
		_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
	})
	sess := liveSession()
	sess.Expires = time.Now().Add(30 * time.Second).UnixMilli()
	writeWorkBuddySession(t, sess)
	got, err := WorkBuddyAuthFor(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Access != "NEW_ACCESS" || got.Refresh != "NEW_REFRESH" || got.UserID != "user-1" {
		t.Fatalf("refreshed = %+v", got)
	}
	h, err := WorkBuddyAccountHeaders(got)
	if err != nil {
		t.Fatal(err)
	}
	if h.Get("X-Product") != "SaaS" || h.Get("X-Requested-With") != "XMLHttpRequest" || h.Get("X-User-Id") != "user-1" {
		t.Fatalf("headers = %v", h)
	}
}

func TestWorkBuddyErrorsDoNotEchoSecrets(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":11212,"msg":"SECRET_TOKEN"}`)
	})
	writeWorkBuddySession(t, liveSession())
	_, _, err := DiscoverWorkBuddyModels(context.Background())
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}

func TestWorkBuddySignOutRemovesSessionAndCaches(t *testing.T) {
	var calls atomic.Int32
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/v3/config":
			_, _ = w.Write(workbuddyJSON(map[string]any{"models": []any{map[string]any{"id": "hy3", "name": "Hy3", "supportsToolCall": true}}}, 0, 200))
		case "/billing/meter/get-user-resource-summary":
			_, _ = w.Write(workbuddyJSON(creditSummary(creditPkg(100, 80, 20)), 0, 200))
		default:
			http.NotFound(w, r)
		}
	})
	writeWorkBuddySession(t, liveSession())
	ctx := context.Background()
	if _, _, err := DiscoverWorkBuddyModels(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkBuddyUsage(ctx, false); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()

	if err := SignOutWorkBuddy(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(WorkBuddyAccountPath()); !os.IsNotExist(err) {
		t.Fatalf("session file still present: %v", err)
	}
	if WorkBuddyStatus().SignedIn || WorkBuddySignedIn() {
		t.Fatal("status still reports a session")
	}
	if _, ok := cachedWorkBuddyModels(); ok {
		t.Fatal("catalog cache survived logout")
	}
	workbuddyCredits.mu.Lock()
	cached := workbuddyCredits.ok
	workbuddyCredits.mu.Unlock()
	if cached {
		t.Fatal("credit cache survived logout")
	}
	if _, err := WorkBuddyAuthFor(ctx, false); err == nil {
		t.Fatal("auth succeeded after logout")
	}
	if _, err := WorkBuddyUsage(ctx, false); err == nil {
		t.Fatal("credits succeeded after logout")
	}
	if calls.Load() != before {
		t.Fatal("logout or later reads reached WorkBuddy")
	}
}

func TestWorkBuddyRefreshDoesNotRestoreLoggedOutSession(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		// Simulate `agy-byom workbuddy logout` from another process.
		_ = os.Remove(WorkBuddyAccountPath())
		_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
	})
	sess := liveSession()
	sess.Expires = time.Now().Add(30 * time.Second).UnixMilli()
	writeWorkBuddySession(t, sess)
	if _, err := WorkBuddyAuthFor(context.Background(), false); err == nil {
		t.Fatal("refresh returned a session after logout")
	}
	if WorkBuddySignedIn() {
		t.Fatal("refresh recreated the session file after logout")
	}
}

func TestWorkBuddyRefreshKeepsReplacementSession(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		other := liveSession()
		other.Access, other.Refresh, other.UserID = "OTHER_ACCESS", "OTHER_REFRESH", "user-2"
		_ = saveWorkBuddySession(other)
		_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
	})
	writeWorkBuddySession(t, liveSession())
	got, err := WorkBuddyAuthFor(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := readWorkBuddySession()
	if err != nil || got.UserID != "user-2" || stored.Access != "OTHER_ACCESS" {
		t.Fatalf("replacement session was overwritten: got=%s stored=%s err=%v", got.UserID, stored.UserID, err)
	}
}

func TestWorkBuddyRevokedRefreshFails(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(workbuddyJSON(nil, 12153, 401))
	})
	writeWorkBuddySession(t, liveSession())
	_, err := WorkBuddyAuthFor(context.Background(), true)
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("revoked refresh err = %v", err)
	}
	stored, rerr := readWorkBuddySession()
	if rerr != nil || stored.Access != "ACCESS" {
		t.Fatalf("failed refresh changed the stored session: %v", rerr)
	}
}

func TestWorkBuddySignInSignOutClearsStatus(t *testing.T) {
	setupWorkBuddyTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/plugin/auth/state":
			_, _ = w.Write(workbuddyJSON(map[string]any{"authUrl": "https://www.workbuddy.ai/login?state=s", "state": "s"}, 0, 200))
		case "/v2/plugin/auth/token":
			_, _ = w.Write(workbuddyJSON(map[string]any{"accessToken": "NEW_ACCESS", "refreshToken": "NEW_REFRESH", "expiresIn": 3600, "domain": "www.workbuddy.ai"}, 0, 200))
		case "/v2/plugin/login/account":
			_, _ = w.Write(workbuddyJSON(map[string]any{"uid": "user-1"}, 0, 200))
		default:
			http.NotFound(w, r)
		}
	})
	m := NewWorkBuddySignIn()
	signIn := func() {
		t.Helper()
		if _, err := m.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for m.Status().State != "done" {
			if time.Now().After(deadline) {
				t.Fatalf("sign-in did not finish: %+v", m.Status())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	signIn()
	st, err := m.SignOut()
	if err != nil || st.SignedIn || st.User != "" || st.State != "idle" {
		t.Fatalf("sign-out status = %+v err=%v", st, err)
	}

	signIn()
	_ = os.Remove(WorkBuddyAccountPath()) // logout from the CLI
	if st := m.Status(); st.SignedIn || st.User != "" || st.State != "idle" {
		t.Fatalf("status after external logout = %+v", st)
	}
}
