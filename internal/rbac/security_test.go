package rbac

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type fakeRBACTx struct {
	pgx.Tx
	rowsAffected int64
	lastSQL      string
}

func (t *fakeRBACTx) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	t.lastSQL = sql
	return pgconn.NewCommandTag("INSERT 0 " + string(rune('0'+t.rowsAffected))), nil
}

func TestInsertScopedGroupItemsTx_RejectsCrossTenantPermissionID(t *testing.T) {
	clientID := uuid.New()
	groupID := uuid.New()
	p1, p2 := uuid.New(), uuid.New()

	// Simulate only 1 of 2 permission IDs belonging to clientID
	tx := &fakeRBACTx{rowsAffected: 1}
	err := insertScopedGroupItemsTx(context.Background(), tx, clientID, groupID, []uuid.UUID{p1, p2})
	if !errors.Is(err, ErrPermissionNotFound) {
		t.Fatalf("expected ErrPermissionNotFound when cross-tenant permID omitted, got %v", err)
	}
	norm := strings.ToLower(strings.Join(strings.Fields(tx.lastSQL), " "))
	if !strings.Contains(norm, "where p.client_id = $2") {
		t.Fatalf("expected client_id filter in SQL, got %q", tx.lastSQL)
	}

	// Simulate both belonging to clientID
	tx2 := &fakeRBACTx{rowsAffected: 2}
	if err := insertScopedGroupItemsTx(context.Background(), tx2, clientID, groupID, []uuid.UUID{p1, p2, p1}); err != nil {
		t.Fatalf("expected success when all unique permIDs belong to clientID, got %v", err)
	}
}
