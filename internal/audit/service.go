package audit

import (
	"context"
	"errors"
	"log"

	"github.com/google/uuid"
)

var (
	ErrClientNotFound = errors.New("client not found")
	ErrNotOwner       = errors.New("not the client owner")
)

type ClientOwnerLookup func(ctx context.Context, clientPK uuid.UUID) (uuid.UUID, error)

type Service struct {
	repo        *Repository
	ownerLookup ClientOwnerLookup
}

func NewService(repo *Repository, ownerLookup ClientOwnerLookup) *Service {
	return &Service{
		repo:        repo,
		ownerLookup: ownerLookup,
	}
}

// Record persists a security audit event. It is nil-safe and never fails the
// caller's primary auth flow if logging encounters a transient DB error.
func (s *Service) Record(ctx context.Context, ev Event) {
	if s == nil || s.repo == nil {
		return
	}
	if err := s.repo.Insert(ctx, ev); err != nil {
		log.Printf("[audit] failed to record action=%s: %v", ev.Action, err)
	}
}

func (s *Service) ListMyLogs(ctx context.Context, userID uuid.UUID, limit int, offset int) ([]AuditLog, error) {
	limit, offset = clampPagination(limit, offset)
	return s.repo.ListByUser(ctx, userID, limit, offset)
}

func (s *Service) ListClientLogs(ctx context.Context, clientPK uuid.UUID, ownerID uuid.UUID, limit int, offset int) ([]AuditLog, error) {
	if s.ownerLookup == nil {
		return nil, ErrClientNotFound
	}
	actualOwnerID, err := s.ownerLookup(ctx, clientPK)
	if err != nil {
		return nil, ErrClientNotFound
	}
	if actualOwnerID != ownerID {
		return nil, ErrNotOwner
	}
	limit, offset = clampPagination(limit, offset)
	return s.repo.ListByClient(ctx, clientPK, limit, offset)
}

func clampPagination(limit int, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}
