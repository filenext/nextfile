package services

import (
	"github.com/filenext/nextfile/internal/models"
	"gorm.io/gorm"
)

func CanAccessAgent(db *gorm.DB, user models.User, agent *models.Agent) bool {
	if user.IsAdmin() {
		return true
	}
	if !agent.IsEnabled() {
		return false
	}
	if agent.AccessMode != "restricted" {
		return true
	}
	var count int64
	db.Model(&models.AgentAccess{}).
		Where("agent_id = ? AND principal_type = ? AND principal_id = ?", agent.ID, "user", user.ID).
		Count(&count)
	if count > 0 {
		return true
	}
	if user.DepartmentID != nil {
		db.Model(&models.AgentAccess{}).
			Where("agent_id = ? AND principal_type = ? AND principal_id = ?", agent.ID, "department", *user.DepartmentID).
			Count(&count)
		return count > 0
	}
	return false
}

func FilterAccessibleAgents(db *gorm.DB, user models.User, items []models.Agent) []models.Agent {
	if user.IsAdmin() {
		return items
	}
	out := make([]models.Agent, 0, len(items))
	for _, item := range items {
		if CanAccessAgent(db, user, &item) {
			out = append(out, item)
		}
	}
	return out
}
