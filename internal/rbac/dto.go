package rbac

import "github.com/google/uuid"

type CreatePermissionRequest struct {
	Name        string  `json:"name" binding:"required,max=120"`
	Value       string  `json:"value" binding:"required,max=128"`
	Description *string `json:"description" binding:"omitempty,max=500"`
}

type UpdatePermissionRequest struct {
	Name        *string `json:"name" binding:"omitempty,max=120"`
	Value       *string `json:"value" binding:"omitempty,max=128"`
	Description *string `json:"description" binding:"omitempty,max=500"`
}

type CreateGroupRequest struct {
	Name          string      `json:"name" binding:"required,max=120"`
	Description   *string     `json:"description" binding:"omitempty,max=500"`
	PermissionIDs []uuid.UUID `json:"permission_ids" binding:"omitempty,max=200"`
}

type UpdateGroupRequest struct {
	Name          *string     `json:"name" binding:"omitempty,max=120"`
	Description   *string     `json:"description" binding:"omitempty,max=500"`
	PermissionIDs []uuid.UUID `json:"permission_ids" binding:"omitempty,max=200"`
}

type AssignUserGroupRequest struct {
	Email     string     `json:"email" binding:"required,email,max=254"`
	GroupID   *uuid.UUID `json:"group_id"`
	GroupName *string    `json:"group_name" binding:"omitempty,max=120"`
}

type UnassignUserGroupRequest struct {
	Email     string     `json:"email" binding:"required,email,max=254"`
	GroupID   *uuid.UUID `json:"group_id"`
	GroupName *string    `json:"group_name" binding:"omitempty,max=120"`
}

type AssignUserGroupResponse struct {
	Status     string     `json:"status"`
	Email      string     `json:"email"`
	UserExists bool       `json:"user_exists"`
	UserID     *uuid.UUID `json:"user_id,omitempty"`
	GroupID    uuid.UUID  `json:"group_id"`
	GroupName  string     `json:"group_name"`
}
