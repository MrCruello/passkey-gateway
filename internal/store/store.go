// Package store keeps all persistent gateway state in one SQLite database.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/webauthn"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrLastAdmin = errors.New("this would leave the gateway without a working administrator")
	ErrConflict  = errors.New("already in use")
)

// Session and link lifetimes.
const (
	IdleTimeout = 12 * time.Hour
	MaxLifetime = 7 * 24 * time.Hour
	InviteTTL   = 24 * time.Hour
	auditKeep   = 90 * 24 * time.Hour
)

// Audit events that visitors can cause as often as they like. Only the newest
// maxFrequent of them are kept, so that they cannot fill the disk.
const (
	EventLoginFailed   = "sign-in failed"
	EventConfirmFailed = "confirmation failed"
	EventAppOpened     = "opened app"
	EventAccessDenied  = "access denied"
)

// maxFrequent is replaceable so tests need fewer entries.
var maxFrequent = 50000

// migrations are applied in order; PRAGMA user_version records how many ran.
var migrations = []string{`
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  handle BLOB NOT NULL UNIQUE,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL
);
CREATE TABLE passkeys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cred_id BLOB NOT NULL UNIQUE,
  label TEXT NOT NULL,
  data TEXT NOT NULL,
  created INTEGER NOT NULL,
  last_used INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX passkeys_user ON passkeys(user_id);
CREATE TABLE apps (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  public_url TEXT NOT NULL UNIQUE,
  port INTEGER NOT NULL UNIQUE,
  upstream TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  pass_host INTEGER NOT NULL,
  insecure_tls INTEGER NOT NULL
);
CREATE TABLE access (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  PRIMARY KEY (user_id, app_id)
) WITHOUT ROWID;
CREATE TABLE invites (
  hash BLOB PRIMARY KEY,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL
);
CREATE TABLE sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  hash BLOB NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  parent_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  verified INTEGER NOT NULL,
  ip TEXT NOT NULL,
  agent TEXT NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_parent ON sessions(parent_id);
CREATE TABLE audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  event TEXT NOT NULL,
  actor TEXT NOT NULL,
  ip TEXT NOT NULL,
  detail TEXT NOT NULL
);
CREATE INDEX audit_at ON audit(at);
`}

type Store struct {
	db *sql.DB
	// Now is replaceable so tests can move time.
	Now func() time.Time
}

func Open(path string) (*Store, error) {
	db, err := sql.Open(driver, path+options)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	s := &Store{db: db, Now: time.Now}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	return s.tx(func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
			return err
		}
		if v > len(migrations) {
			return errors.New("the database was created by a newer version of the gateway")
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.Exec(migrations[v]); err != nil {
				return err
			}
		}
		_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", v))
		return err
	})
}

func (s *Store) tx(fn func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) now() int64 { return s.Now().Unix() }

// NewToken returns a random secret and the hash under which it is stored.
func NewToken() (string, []byte) {
	b := make([]byte, 32)
	rand.Read(b) // never returns an error
	t := base64.RawURLEncoding.EncodeToString(b)
	return t, Hash(t)
}

func Hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// one turns "no row changed" into ErrNotFound.
func one(res sql.Result, err error) error {
	if err != nil {
		return conflict(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func conflict(err error) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed") {
		return fmt.Errorf("%w (%v)", ErrConflict, err)
	}
	return err
}

func noRows(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// --- settings ---

func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE key=?", key).Scan(&v)
	return v, noRows(err)
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value)
	return err
}

// --- users ---

type User struct {
	ID       int64
	Handle   []byte
	Name     string
	Admin    bool
	Disabled bool
	Created  int64
	Passkeys []Passkey
}

type Passkey struct {
	ID       int64
	Label    string
	Created  int64
	LastUsed int64
	Cred     webauthn.Credential
}

func (u *User) WebAuthnID() []byte          { return u.Handle }
func (u *User) WebAuthnName() string        { return u.Name }
func (u *User) WebAuthnDisplayName() string { return u.Name }
func (u *User) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, len(u.Passkeys))
	for i, p := range u.Passkeys {
		out[i] = p.Cred
	}
	return out
}

// CleanName checks a name that people will see.
func CleanName(raw string) (string, error) {
	n := strings.TrimSpace(raw)
	if n == "" || len([]rune(n)) > 64 || strings.ContainsFunc(n, func(c rune) bool { return !unicode.IsPrint(c) }) {
		return "", errors.New("enter a name of up to 64 characters")
	}
	return n, nil
}

func (s *Store) CreateUser(name string, admin bool) (int64, error) {
	handle := make([]byte, 64)
	rand.Read(handle)
	res, err := s.db.Exec("INSERT INTO users(handle,name,admin,created) VALUES(?,?,?,?)", handle, name, admin, s.now())
	if err != nil {
		return 0, conflict(err)
	}
	return res.LastInsertId()
}

func (s *Store) user(where string, arg any) (*User, error) {
	u := &User{}
	err := s.db.QueryRow("SELECT id,handle,name,admin,disabled,created FROM users WHERE "+where, arg).
		Scan(&u.ID, &u.Handle, &u.Name, &u.Admin, &u.Disabled, &u.Created)
	if err != nil {
		return nil, noRows(err)
	}
	u.Passkeys, err = s.passkeys(u.ID)
	return u, err
}

func (s *Store) User(id int64) (*User, error)          { return s.user("id=?", id) }
func (s *Store) UserByHandle(h []byte) (*User, error)  { return s.user("handle=?", h) }
func (s *Store) UserByName(name string) (*User, error) { return s.user("name=?", name) }

func (s *Store) passkeys(userID int64) ([]Passkey, error) {
	rows, err := s.db.Query("SELECT id,label,data,created,last_used FROM passkeys WHERE user_id=? ORDER BY id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		var p Passkey
		var data string
		if err := rows.Scan(&p.ID, &p.Label, &data, &p.Created, &p.LastUsed); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(data), &p.Cred); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) Users() ([]*User, error) {
	rows, err := s.db.Query("SELECT id FROM users ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []*User
	for _, id := range ids {
		u, err := s.User(id)
		if errors.Is(err, ErrNotFound) {
			continue // deleted in the meantime
		}
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}

// guarded runs a change and rolls it back if it would remove the last
// administrator who can still sign in.
func (s *Store) guarded(fn func(*sql.Tx) error) error {
	const q = `SELECT count(*) FROM users u WHERE admin=1 AND disabled=0
		AND EXISTS(SELECT 1 FROM passkeys p WHERE p.user_id=u.id)`
	return s.tx(func(tx *sql.Tx) error {
		var before, after int
		if err := tx.QueryRow(q).Scan(&before); err != nil {
			return err
		}
		if err := fn(tx); err != nil {
			return err
		}
		if err := tx.QueryRow(q).Scan(&after); err != nil {
			return err
		}
		if before > 0 && after == 0 {
			return ErrLastAdmin
		}
		return nil
	})
}

// UpdateUser changes name, role and state. Disabling ends every session and
// cancels any pending enrollment link.
func (s *Store) UpdateUser(id int64, name string, admin, disabled bool) error {
	return s.guarded(func(tx *sql.Tx) error { return updateUser(tx, id, name, admin, disabled) })
}

// SaveUser is UpdateUser that also replaces which apps the user may open.
func (s *Store) SaveUser(id int64, name string, admin, disabled bool, appIDs []int64) error {
	return s.guarded(func(tx *sql.Tx) error {
		if err := updateUser(tx, id, name, admin, disabled); err != nil {
			return err
		}
		return setAccess(tx, "user_id", "app_id", "apps", id, appIDs)
	})
}

func updateUser(tx *sql.Tx, id int64, name string, admin, disabled bool) error {
	if err := one(tx.Exec("UPDATE users SET name=?,admin=?,disabled=? WHERE id=?", name, admin, disabled, id)); err != nil {
		return err
	}
	if !disabled {
		return nil
	}
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id=?", id); err != nil {
		return err
	}
	_, err := tx.Exec("DELETE FROM invites WHERE user_id=?", id)
	return err
}

func (s *Store) DeleteUser(id int64) error {
	return s.guarded(func(tx *sql.Tx) error {
		return one(tx.Exec("DELETE FROM users WHERE id=?", id))
	})
}

// --- passkeys and enrollment ---

func insertPasskey(tx *sql.Tx, userID int64, label string, c *webauthn.Credential, now int64) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO passkeys(user_id,cred_id,label,data,created) VALUES(?,?,?,?,?)", userID, c.ID, label, string(data), now)
	return conflict(err)
}

func (s *Store) AddPasskey(userID int64, label string, c *webauthn.Credential) error {
	return s.tx(func(tx *sql.Tx) error { return insertPasskey(tx, userID, label, c, s.now()) })
}

// SavePasskeyUse stores the updated signature counter and flags after a login.
func (s *Store) SavePasskeyUse(c *webauthn.Credential) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return one(s.db.Exec("UPDATE passkeys SET data=?,last_used=? WHERE cred_id=?", string(data), s.now(), c.ID))
}

// DeletePasskey removes a passkey and ends the user's sessions, except
// keepSession, because a removed passkey usually means a lost device.
func (s *Store) DeletePasskey(userID, passkeyID, keepSession int64) error {
	return s.guarded(func(tx *sql.Tx) error {
		if err := one(tx.Exec("DELETE FROM passkeys WHERE id=? AND user_id=?", passkeyID, userID)); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM sessions WHERE user_id=? AND parent_id IS NULL AND id<>?", userID, keepSession)
		return err
	})
}

// CreateInvite returns a one-time enrollment token, replacing any earlier one.
func (s *Store) CreateInvite(userID int64) (string, error) {
	token, hash := NewToken()
	_, err := s.db.Exec(`INSERT INTO invites(hash,user_id,expires) VALUES(?,?,?)
		ON CONFLICT(user_id) DO UPDATE SET hash=excluded.hash,expires=excluded.expires`,
		hash, userID, s.Now().Add(InviteTTL).Unix())
	return token, err
}

func (s *Store) InviteUser(hash []byte) (*User, error) {
	var id int64
	err := s.db.QueryRow(`SELECT i.user_id FROM invites i JOIN users u ON u.id=i.user_id
		WHERE i.hash=? AND i.expires>? AND u.disabled=0`, hash, s.now()).Scan(&id)
	if err != nil {
		return nil, noRows(err)
	}
	return s.User(id)
}

// RedeemInvite uses up the invite and stores the passkey in one step.
func (s *Store) RedeemInvite(hash []byte, userID int64, label string, c *webauthn.Credential) error {
	return s.tx(func(tx *sql.Tx) error {
		if err := one(tx.Exec(`DELETE FROM invites WHERE hash=? AND user_id=? AND expires>?
			AND EXISTS(SELECT 1 FROM users WHERE id=? AND disabled=0)`, hash, userID, s.now(), userID)); err != nil {
			return err
		}
		return insertPasskey(tx, userID, label, c, s.now())
	})
}

// --- apps ---

type App struct {
	ID          int64
	Name        string
	PublicURL   string // scheme://host[:port], no trailing slash
	Port        int
	Upstream    string
	Enabled     bool
	PassHost    bool
	InsecureTLS bool
}

const appCols = "SELECT a.id,a.name,a.public_url,a.port,a.upstream,a.enabled,a.pass_host,a.insecure_tls FROM apps a "

type scanner interface{ Scan(...any) error }

func scanApp(sc scanner) (a App, err error) {
	err = sc.Scan(&a.ID, &a.Name, &a.PublicURL, &a.Port, &a.Upstream, &a.Enabled, &a.PassHost, &a.InsecureTLS)
	return a, noRows(err)
}

func (s *Store) apps(q string, args ...any) ([]App, error) {
	rows, err := s.db.Query(appCols+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) Apps() ([]App, error) { return s.apps("ORDER BY a.name, a.id") }

// AppsFor lists the enabled apps a user may open.
func (s *Store) AppsFor(userID int64) ([]App, error) {
	return s.apps("JOIN access x ON x.app_id=a.id WHERE x.user_id=? AND a.enabled=1 ORDER BY a.name, a.id", userID)
}

func (s *Store) App(id int64) (App, error) {
	return scanApp(s.db.QueryRow(appCols+"WHERE a.id=?", id))
}

// SaveApp creates the app when ID is 0, and replaces who may open it.
func (s *Store) SaveApp(a *App, userIDs []int64) error {
	return s.tx(func(tx *sql.Tx) error {
		id := a.ID
		if id == 0 {
			res, err := tx.Exec("INSERT INTO apps(name,public_url,port,upstream,enabled,pass_host,insecure_tls) VALUES(?,?,?,?,?,?,?)",
				a.Name, a.PublicURL, a.Port, a.Upstream, a.Enabled, a.PassHost, a.InsecureTLS)
			if err != nil {
				return conflict(err)
			}
			if id, err = res.LastInsertId(); err != nil {
				return err
			}
		} else if err := one(tx.Exec("UPDATE apps SET name=?,public_url=?,port=?,upstream=?,enabled=?,pass_host=?,insecure_tls=? WHERE id=?",
			a.Name, a.PublicURL, a.Port, a.Upstream, a.Enabled, a.PassHost, a.InsecureTLS, id)); err != nil {
			return err
		}
		if err := setAccess(tx, "app_id", "user_id", "users", id, userIDs); err != nil {
			return err
		}
		a.ID = id
		return nil
	})
}

func (s *Store) DeleteApp(id int64) error {
	return one(s.db.Exec("DELETE FROM apps WHERE id=?", id))
}

// --- access ---

// setAccess skips others that no longer exist: a form may have been open while
// one of them was deleted.
func setAccess(tx *sql.Tx, ownCol, otherCol, otherTable string, own int64, others []int64) error {
	if _, err := tx.Exec("DELETE FROM access WHERE "+ownCol+"=?", own); err != nil {
		return err
	}
	for _, o := range others {
		if _, err := tx.Exec("INSERT OR IGNORE INTO access("+ownCol+","+otherCol+") SELECT ?,id FROM "+otherTable+" WHERE id=?", own, o); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) idSet(q string, arg int64) (map[int64]bool, error) {
	rows, err := s.db.Query(q, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (s *Store) UserAccess(userID int64) (map[int64]bool, error) {
	return s.idSet("SELECT app_id FROM access WHERE user_id=?", userID)
}

func (s *Store) AppAccess(appID int64) (map[int64]bool, error) {
	return s.idSet("SELECT user_id FROM access WHERE app_id=?", appID)
}

// --- sessions ---

type Session struct {
	ID       int64
	UserID   int64
	UserName string
	Admin    bool
	Created  int64
	LastSeen int64
	Verified int64 // last time a passkey was used in this session
	IP       string
	Agent    string
}

const sessionCols = `SELECT s.id,s.user_id,u.name,u.admin,s.created,s.last_seen,s.verified,s.ip,s.agent
	FROM sessions s JOIN users u ON u.id=s.user_id `

func scanSession(sc scanner) (*Session, error) {
	v := &Session{}
	err := sc.Scan(&v.ID, &v.UserID, &v.UserName, &v.Admin, &v.Created, &v.LastSeen, &v.Verified, &v.IP, &v.Agent)
	if err != nil {
		return nil, noRows(err)
	}
	return v, nil
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// CreateSession starts a sign-in session on the auth host.
func (s *Store) CreateSession(userID int64, ip, agent string) (string, error) {
	token, hash := NewToken()
	now := s.Now()
	_, err := s.db.Exec(`INSERT INTO sessions(hash,user_id,created,last_seen,expires,verified,ip,agent) VALUES(?,?,?,?,?,?,?,?)`,
		hash, userID, now.Unix(), now.Unix(), now.Add(MaxLifetime).Unix(), now.Unix(), ip, clip(agent, 300))
	return token, err
}

// CreateAppSession starts a session on one app. It inherits the lifetime of
// the sign-in session it came from and is deleted together with it.
func (s *Store) CreateAppSession(parentID, appID int64, ip, agent string) (string, error) {
	token, hash := NewToken()
	now := s.now()
	err := one(s.db.Exec(`INSERT INTO sessions(hash,user_id,app_id,parent_id,created,last_seen,expires,verified,ip,agent)
		SELECT ?,user_id,?,id,?,?,expires,verified,?,? FROM sessions WHERE id=? AND parent_id IS NULL AND expires>?`,
		hash, appID, now, now, ip, clip(agent, 300), parentID, now))
	return token, err
}

// AuthSession finds a valid sign-in session.
func (s *Store) AuthSession(hash []byte) (*Session, error) {
	now := s.Now()
	return scanSession(s.db.QueryRow(sessionCols+`WHERE s.hash=? AND s.parent_id IS NULL AND u.disabled=0
		AND s.expires>? AND s.last_seen>?`, hash, now.Unix(), now.Add(-IdleTimeout).Unix()))
}

const appSessionValid = `JOIN sessions p ON p.id=s.parent_id
	JOIN apps a ON a.id=s.app_id
	JOIN access x ON x.user_id=s.user_id AND x.app_id=s.app_id
	WHERE s.app_id=? AND u.disabled=0 AND a.enabled=1 AND s.expires>?
	AND s.last_seen>? AND p.last_seen>? AND `

// AppSession finds a valid session for one app. Everything that can revoke
// access is part of the query, so a change takes effect on the next request.
func (s *Store) AppSession(hash []byte, appID int64) (*Session, error) {
	now, idle := s.now(), s.Now().Add(-IdleTimeout).Unix()
	return scanSession(s.db.QueryRow(sessionCols+appSessionValid+"s.hash=?", appID, now, idle, idle, hash))
}

// AppSessionByID is AppSession for connections that are already open.
func (s *Store) AppSessionByID(id, appID int64) (*Session, error) {
	now, idle := s.now(), s.Now().Add(-IdleTimeout).Unix()
	return scanSession(s.db.QueryRow(sessionCols+appSessionValid+"s.id=?", appID, now, idle, idle, id))
}

// Touch records activity on a session and its parent, at most once a minute.
func (s *Store) Touch(v *Session) error {
	now := s.now()
	if now-v.LastSeen < 60 {
		return nil
	}
	_, err := s.db.Exec("UPDATE sessions SET last_seen=? WHERE id=? OR id=(SELECT parent_id FROM sessions WHERE id=?)", now, v.ID, v.ID)
	return err
}

func (s *Store) MarkVerified(sessionID int64) error {
	return one(s.db.Exec("UPDATE sessions SET verified=? WHERE id=?", s.now(), sessionID))
}

// UserSessions lists sign-in sessions, not the per-app sessions below them.
func (s *Store) UserSessions(userID int64) ([]*Session, error) {
	now := s.Now()
	rows, err := s.db.Query(sessionCols+`WHERE s.user_id=? AND s.parent_id IS NULL AND s.expires>? AND s.last_seen>?
		ORDER BY s.last_seen DESC`, userID, now.Unix(), now.Add(-IdleTimeout).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		v, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSession(userID, id int64) error {
	return one(s.db.Exec("DELETE FROM sessions WHERE id=? AND user_id=?", id, userID))
}

// --- audit ---

type AuditEntry struct {
	ID     int64
	At     int64
	Event  string
	Actor  string
	IP     string
	Detail string
}

func (s *Store) Audit(event, actor, ip, detail string) error {
	_, err := s.db.Exec("INSERT INTO audit(at,event,actor,ip,detail) VALUES(?,?,?,?,?)", s.now(), event, actor, ip, clip(detail, 500))
	return err
}

// AuditLog returns up to limit entries older than the entry with ID before,
// newest first. Pass 0 to start from the newest.
func (s *Store) AuditLog(before int64, limit int) ([]AuditEntry, error) {
	rows, err := s.db.Query("SELECT id,at,event,actor,ip,detail FROM audit WHERE ?=0 OR id<? ORDER BY id DESC LIMIT ?", before, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Event, &e.Actor, &e.IP, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Cleanup removes expired sessions, invites and old audit entries.
func (s *Store) Cleanup() error {
	now := s.Now()
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM sessions WHERE expires<=? OR last_seen<=?", now.Unix(), now.Add(-IdleTimeout).Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM invites WHERE expires<=?", now.Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM audit WHERE at<?", now.Add(-auditKeep).Unix()); err != nil {
			return err
		}
		const frequent = "event IN (?1,?2,?3,?4)"
		_, err := tx.Exec("DELETE FROM audit WHERE "+frequent+" AND id<=(SELECT id FROM audit WHERE "+frequent+" ORDER BY id DESC LIMIT 1 OFFSET ?5)",
			EventLoginFailed, EventConfirmFailed, EventAppOpened, EventAccessDenied, maxFrequent)
		return err
	})
}
