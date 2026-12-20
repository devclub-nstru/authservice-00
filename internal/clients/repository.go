package clients

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) Create(ctx context.Context, client Client, redirectURIs []string, postLogoutRedirectURIs []string, allowedOrigins []string, allowedDomains []string) (*Client, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if client.AccessMode == "" {
		client.AccessMode = AccessModeOpen
	}

	query := `
		INSERT INTO clients (owner_id, client_id, client_secret_hash, name, avatar_url, access_mode, frontchannel_logout_uri, backchannel_logout_uri)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, owner_id, client_id, client_secret_hash, name, avatar_url, access_mode, frontchannel_logout_uri, backchannel_logout_uri, created_at, updated_at`

	row := tx.QueryRow(ctx, query,
		client.OwnerID, client.ClientID, client.ClientSecretHash,
		client.Name, client.AvatarURL, client.AccessMode, client.FrontChannelLogoutURI, client.BackChannelLogoutURI,
	)

	created, err := scanClient(row)
	if err != nil {
		return nil, err
	}

	for _, uri := range redirectURIs {
		_, err := tx.Exec(ctx,
			`INSERT INTO client_redirect_uris (client_id, uri) VALUES ($1, $2)`,
			created.ID, uri,
		)
		if err != nil {
			return nil, err
		}
	}

	for _, uri := range postLogoutRedirectURIs {
		_, err := tx.Exec(ctx,
			`INSERT INTO client_post_logout_redirect_uris (client_id, uri) VALUES ($1, $2) ON CONFLICT (client_id, uri) DO NOTHING`,
			created.ID, uri,
		)
		if err != nil {
			return nil, err
		}
	}

	for _, origin := range allowedOrigins {
		_, err := tx.Exec(ctx,
			`INSERT INTO client_allowed_origins (client_id, origin) VALUES ($1, $2)`,
			created.ID, origin,
		)
		if err != nil {
			return nil, err
		}
	}

	for _, domain := range allowedDomains {
		_, err := tx.Exec(ctx,
			`INSERT INTO client_allowed_domains (client_id, domain) VALUES ($1, $2) ON CONFLICT (client_id, domain) DO NOTHING`,
			created.ID, domain,
		)
		if err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return created, nil
}

func (r *Repository) FindByID(ctx context.Context, id uuid.UUID) (*Client, error) {
	query := `
		SELECT id, owner_id, client_id, client_secret_hash, name, avatar_url, access_mode, frontchannel_logout_uri, backchannel_logout_uri, created_at, updated_at
		FROM clients WHERE id = $1`
	return scanClient(r.db.QueryRow(ctx, query, id))
}

func (r *Repository) FindByClientID(ctx context.Context, clientID string) (*Client, error) {
	query := `
		SELECT id, owner_id, client_id, client_secret_hash, name, avatar_url, access_mode, frontchannel_logout_uri, backchannel_logout_uri, created_at, updated_at
		FROM clients WHERE client_id = $1`
	return scanClient(r.db.QueryRow(ctx, query, clientID))
}

func (r *Repository) ListByOwner(ctx context.Context, ownerID uuid.UUID) ([]Client, error) {
	query := `
		SELECT id, owner_id, client_id, client_secret_hash, name, avatar_url, access_mode, frontchannel_logout_uri, backchannel_logout_uri, created_at, updated_at
		FROM clients WHERE owner_id = $1 ORDER BY created_at DESC`

	rows, err := r.db.Query(ctx, query, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var clients []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		clients = append(clients, *c)
	}
	return clients, rows.Err()
}

func (r *Repository) Update(ctx context.Context, id uuid.UUID, name *string, avatarURL *string, accessMode *string, redirectURIs []string, postLogoutRedirectURIs []string, allowedOrigins []string, allowedDomains []string, frontchannelLogoutURI *string, backchannelLogoutURI *string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if name != nil {
		_, err := tx.Exec(ctx,
			`UPDATE clients SET name = $2, updated_at = $3 WHERE id = $1`,
			id, *name, time.Now(),
		)
		if err != nil {
			return err
		}
	}

	if avatarURL != nil {
		_, err := tx.Exec(ctx,
			`UPDATE clients SET avatar_url = $2, updated_at = $3 WHERE id = $1`,
			id, *avatarURL, time.Now(),
		)
		if err != nil {
			return err
		}
	}

	if accessMode != nil {
		_, err := tx.Exec(ctx,
			`UPDATE clients SET access_mode = $2, updated_at = $3 WHERE id = $1`,
			id, *accessMode, time.Now(),
		)
		if err != nil {
			return err
		}
	}

	if frontchannelLogoutURI != nil {
		_, err := tx.Exec(ctx,
			`UPDATE clients SET frontchannel_logout_uri = $2, updated_at = $3 WHERE id = $1`,
			id, *frontchannelLogoutURI, time.Now(),
		)
		if err != nil {
			return err
		}
	}

	if backchannelLogoutURI != nil {
		_, err := tx.Exec(ctx,
			`UPDATE clients SET backchannel_logout_uri = $2, updated_at = $3 WHERE id = $1`,
			id, *backchannelLogoutURI, time.Now(),
		)
		if err != nil {
			return err
		}
	}

	if redirectURIs != nil {
		_, err := tx.Exec(ctx, `DELETE FROM client_redirect_uris WHERE client_id = $1`, id)
		if err != nil {
			return err
		}
		for _, uri := range redirectURIs {
			_, err := tx.Exec(ctx,
				`INSERT INTO client_redirect_uris (client_id, uri) VALUES ($1, $2)`,
				id, uri,
			)
			if err != nil {
				return err
			}
		}
	}

	if postLogoutRedirectURIs != nil {
		_, err := tx.Exec(ctx, `DELETE FROM client_post_logout_redirect_uris WHERE client_id = $1`, id)
		if err != nil {
			return err
		}
		for _, uri := range postLogoutRedirectURIs {
			_, err := tx.Exec(ctx,
				`INSERT INTO client_post_logout_redirect_uris (client_id, uri) VALUES ($1, $2) ON CONFLICT (client_id, uri) DO NOTHING`,
				id, uri,
			)
			if err != nil {
				return err
			}
		}
	}

	if allowedOrigins != nil {
		_, err := tx.Exec(ctx, `DELETE FROM client_allowed_origins WHERE client_id = $1`, id)
		if err != nil {
			return err
		}
		for _, origin := range allowedOrigins {
			_, err := tx.Exec(ctx,
				`INSERT INTO client_allowed_origins (client_id, origin) VALUES ($1, $2)`,
				id, origin,
			)
			if err != nil {
				return err
			}
		}
	}

	if allowedDomains != nil {
		_, err := tx.Exec(ctx, `DELETE FROM client_allowed_domains WHERE client_id = $1`, id)
		if err != nil {
			return err
		}
		for _, domain := range allowedDomains {
			_, err := tx.Exec(ctx,
				`INSERT INTO client_allowed_domains (client_id, domain) VALUES ($1, $2) ON CONFLICT (client_id, domain) DO NOTHING`,
				id, domain,
			)
			if err != nil {
				return err
			}
		}
	}

	return tx.Commit(ctx)
}

func (r *Repository) UpdateSecretHash(ctx context.Context, id uuid.UUID, hash string) error {
	_, err := r.db.Exec(ctx,
		`UPDATE clients SET client_secret_hash = $2, updated_at = $3 WHERE id = $1`,
		id, hash, time.Now(),
	)
	return err
}

func (r *Repository) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.Exec(ctx, `DELETE FROM clients WHERE id = $1`, id)
	return err
}

func (r *Repository) ListRedirectURIs(ctx context.Context, clientPK uuid.UUID) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT uri FROM client_redirect_uris WHERE client_id = $1`,
		clientPK,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var uris []string
	for rows.Next() {
		var uri string
		if err := rows.Scan(&uri); err != nil {
			return nil, err
		}
		uris = append(uris, uri)
	}
	return uris, rows.Err()
}

func (r *Repository) ListPostLogoutRedirectURIs(ctx context.Context, clientPK uuid.UUID) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT uri FROM client_post_logout_redirect_uris WHERE client_id = $1`,
		clientPK,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var uris []string
	for rows.Next() {
		var uri string
		if err := rows.Scan(&uri); err != nil {
			return nil, err
		}
		uris = append(uris, uri)
	}
	return uris, rows.Err()
}

func (r *Repository) ListAllowedOrigins(ctx context.Context, clientPK uuid.UUID) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT origin FROM client_allowed_origins WHERE client_id = $1`,
		clientPK,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var origins []string
	for rows.Next() {
		var origin string
		if err := rows.Scan(&origin); err != nil {
			return nil, err
		}
		origins = append(origins, origin)
	}
	return origins, rows.Err()
}

func (r *Repository) HasRedirectURI(ctx context.Context, clientPK uuid.UUID, uri string) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM client_redirect_uris WHERE client_id = $1 AND uri = $2)`,
		clientPK, uri,
	).Scan(&exists)
	return exists, err
}

// Membership operations

func (r *Repository) AddMember(ctx context.Context, clientPK uuid.UUID, userID uuid.UUID, role string) (*Membership, error) {
	if role == "" {
		role = "member"
	}
	query := `
		INSERT INTO client_memberships (client_id, user_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (client_id, user_id) DO NOTHING
		RETURNING id, client_id, user_id, role, created_at`

	var m Membership
	err := r.db.QueryRow(ctx, query, clientPK, userID, role).Scan(
		&m.ID, &m.ClientPK, &m.UserID, &m.Role, &m.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *Repository) RemoveMember(ctx context.Context, clientPK uuid.UUID, userID uuid.UUID) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM client_memberships WHERE client_id = $1 AND user_id = $2`,
		clientPK, userID,
	)
	return err
}

func (r *Repository) IsMember(ctx context.Context, clientPK uuid.UUID, userID uuid.UUID) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM client_memberships WHERE client_id = $1 AND user_id = $2)`,
		clientPK, userID,
	).Scan(&exists)
	return exists, err
}

func (r *Repository) ListMembers(ctx context.Context, clientPK uuid.UUID) ([]MemberProfile, error) {
	query := `
		SELECT u.id, u.email, u.name, u.avatar_url, m.role, m.created_at
		FROM client_memberships m
		JOIN users u ON m.user_id = u.id
		WHERE m.client_id = $1
		ORDER BY m.created_at ASC`

	rows, err := r.db.Query(ctx, query, clientPK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var members []MemberProfile
	for rows.Next() {
		var mp MemberProfile
		if err := rows.Scan(&mp.UserID, &mp.Email, &mp.Name, &mp.AvatarURL, &mp.Role, &mp.JoinedAt); err != nil {
			return nil, err
		}
		members = append(members, mp)
	}
	return members, rows.Err()
}

func (r *Repository) ListConnectedByUser(ctx context.Context, userID uuid.UUID) ([]ConnectedClient, error) {
	query := `
		SELECT c.id, c.client_id, c.name, c.avatar_url, m.role, m.created_at
		FROM client_memberships m
		JOIN clients c ON m.client_id = c.id
		WHERE m.user_id = $1
		ORDER BY m.created_at DESC`

	rows, err := r.db.Query(ctx, query, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var clients []ConnectedClient
	for rows.Next() {
		var cc ConnectedClient
		if err := rows.Scan(&cc.ID, &cc.ClientID, &cc.Name, &cc.AvatarURL, &cc.Role, &cc.ConnectedAt); err != nil {
			return nil, err
		}
		clients = append(clients, cc)
	}
	return clients, rows.Err()
}

func (r *Repository) ListAllowedDomains(ctx context.Context, clientPK uuid.UUID) ([]string, error) {
	rows, err := r.db.Query(ctx,
		`SELECT domain FROM client_allowed_domains WHERE client_id = $1 ORDER BY domain ASC`,
		clientPK,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		domains = append(domains, d)
	}
	return domains, rows.Err()
}

func (r *Repository) HasAllowedDomain(ctx context.Context, clientPK uuid.UUID, domain string) (bool, error) {
	var exists bool
	err := r.db.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM client_allowed_domains WHERE client_id = $1 AND domain = $2)`,
		clientPK, domain,
	).Scan(&exists)
	return exists, err
}

func (r *Repository) AddAllowedEmail(ctx context.Context, clientPK uuid.UUID, email string, role string) (*PendingInvite, error) {
	if role == "" {
		role = "member"
	}
	query := `
		INSERT INTO client_allowed_emails (client_id, email, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (client_id, email) DO NOTHING
		RETURNING id, client_id, email, role, created_at`

	var inv PendingInvite
	err := r.db.QueryRow(ctx, query, clientPK, email, role).Scan(
		&inv.ID, &inv.ClientPK, &inv.Email, &inv.Role, &inv.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (r *Repository) FindAllowedEmail(ctx context.Context, clientPK uuid.UUID, email string) (*PendingInvite, error) {
	query := `
		SELECT id, client_id, email, role, created_at
		FROM client_allowed_emails
		WHERE client_id = $1 AND email = $2`

	var inv PendingInvite
	err := r.db.QueryRow(ctx, query, clientPK, email).Scan(
		&inv.ID, &inv.ClientPK, &inv.Email, &inv.Role, &inv.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &inv, nil
}

func (r *Repository) ListAllowedEmails(ctx context.Context, clientPK uuid.UUID) ([]PendingInvite, error) {
	rows, err := r.db.Query(ctx,
		`SELECT id, client_id, email, role, created_at FROM client_allowed_emails WHERE client_id = $1 ORDER BY created_at DESC`,
		clientPK,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var invites []PendingInvite
	for rows.Next() {
		var inv PendingInvite
		if err := rows.Scan(&inv.ID, &inv.ClientPK, &inv.Email, &inv.Role, &inv.CreatedAt); err != nil {
			return nil, err
		}
		invites = append(invites, inv)
	}
	return invites, rows.Err()
}

func (r *Repository) RemoveAllowedEmail(ctx context.Context, clientPK uuid.UUID, inviteID uuid.UUID) (bool, error) {
	tag, err := r.db.Exec(ctx,
		`DELETE FROM client_allowed_emails WHERE id = $1 AND client_id = $2`,
		inviteID, clientPK,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *Repository) DeleteAllowedEmailByAddress(ctx context.Context, clientPK uuid.UUID, email string) error {
	_, err := r.db.Exec(ctx,
		`DELETE FROM client_allowed_emails WHERE client_id = $1 AND email = $2`,
		clientPK, email,
	)
	return err
}

func scanClient(row pgx.Row) (*Client, error) {
	var c Client
	if err := row.Scan(
		&c.ID, &c.OwnerID, &c.ClientID, &c.ClientSecretHash,
		&c.Name, &c.AvatarURL, &c.AccessMode, &c.FrontChannelLogoutURI, &c.BackChannelLogoutURI, &c.CreatedAt, &c.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &c, nil
}
