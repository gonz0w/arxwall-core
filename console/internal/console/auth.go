// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gonz0w/arxwall-console/internal/backend"
	"github.com/gonz0w/arxwall-console/internal/privatefile"
)

const sessionCookie = "arxwall_session"
const loginCookie = "arxwall_login"
const sessionLimit = 64

type session struct {
	csrf          string
	created, last time.Time
	notice        string
}
type auth struct {
	mu       sync.Mutex
	verifier [32]byte
	key      [32]byte
	sessions map[[32]byte]session
	now      func() time.Time
	tokens   float64
	updated  time.Time
}

func newAuth(directory string, client *backend.Client) (*auth, error) {
	name := "console.token"
	if client != nil && client.ChangesEnabled() {
		name = "operator.token"
	}
	token, err := privatefile.Load(directory, name)
	if name == "operator.token" {
		if !client.SeparateLogin(token) {
			return nil, privatefile.ErrPrivate
		}
		prior, e := privatefile.Load(directory, "console.token")
		if e != nil || prior == token {
			return nil, privatefile.ErrPrivate
		}
	}
	if err != nil {
		return nil, err
	}
	a := &auth{verifier: sha256.Sum256([]byte(token)), sessions: make(map[[32]byte]session), now: time.Now, tokens: 10, updated: time.Now()}
	if _, err = rand.Read(a.key[:]); err != nil {
		return nil, privatefile.ErrPrivate
	}
	return a, nil
}
func cookie(r *http.Request, name string) string {
	values := r.CookiesNamed(name)
	if len(values) != 1 || len(values[0].Value) > 160 {
		return ""
	}
	return values[0].Value
}
func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: false, MaxAge: maxAge})
}
func (a *auth) sign(value string) string {
	mac := hmac.New(sha256.New, a.key[:])
	mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func (a *auth) prelogin() (string, error) {
	nonce, err := privatefile.Random()
	if err != nil {
		return "", err
	}
	value := nonce + "." + strconv.FormatInt(a.now().Add(5*time.Minute).Unix(), 10)
	return value + "." + a.sign(value), nil
}
func (a *auth) validPrelogin(value, csrf string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 || !privatefile.Canonical(parts[0]) || len(csrf) != len(value) || subtle.ConstantTimeCompare([]byte(value), []byte(csrf)) != 1 {
		return false
	}
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	now := a.now().Unix()
	return err == nil && strconv.FormatInt(expiry, 10) == parts[1] && expiry > now && expiry <= now+300 && hmac.Equal([]byte(parts[2]), []byte(a.sign(parts[0]+"."+parts[1])))
}
func (a *auth) allowLogin() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	elapsed := now.Sub(a.updated).Seconds()
	if elapsed > 0 {
		a.tokens = min(10, a.tokens+elapsed*0.5)
		a.updated = now
	}
	if a.tokens < 1 {
		return false
	}
	a.tokens--
	return true
}
func (a *auth) accepts(token string) bool {
	if !privatefile.Canonical(token) {
		return false
	}
	value := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(value[:], a.verifier[:]) == 1
}
func (a *auth) expired(s session, now time.Time) bool {
	return now.Before(s.created) || now.Before(s.last) || now.Sub(s.created) >= 8*time.Hour || now.Sub(s.last) >= 20*time.Minute
}
func (a *auth) login(old string) (string, error) {
	token, err := privatefile.Random()
	if err != nil {
		return "", err
	}
	csrf, err := privatefile.Random()
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for key, value := range a.sessions {
		if a.expired(value, now) {
			delete(a.sessions, key)
		}
	}
	if privatefile.Canonical(old) {
		delete(a.sessions, sha256.Sum256([]byte(old)))
	}
	if len(a.sessions) >= sessionLimit {
		return "", errBusy
	}
	a.sessions[sha256.Sum256([]byte(token))] = session{csrf: csrf, created: now, last: now}
	return token, nil
}
func (a *auth) read(token string) (session, bool) {
	if !privatefile.Canonical(token) {
		return session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sha256.Sum256([]byte(token))
	value, ok := a.sessions[key]
	now := a.now()
	if !ok {
		return session{}, false
	}
	if a.expired(value, now) {
		delete(a.sessions, key)
		return session{}, false
	}
	value.last = now
	a.sessions[key] = value
	return value, true
}
func (a *auth) logout(token string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, sha256.Sum256([]byte(token)))
}
func (a *auth) notice(token, text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sha256.Sum256([]byte(token))
	value, ok := a.sessions[key]
	if ok {
		value.notice = text
		a.sessions[key] = value
	}
}
func (a *auth) takeNotice(token string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := sha256.Sum256([]byte(token))
	value, ok := a.sessions[key]
	if !ok {
		return ""
	}
	text := value.notice
	value.notice = ""
	a.sessions[key] = value
	return text
}
